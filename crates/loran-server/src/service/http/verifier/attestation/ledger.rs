//! Durable authorization state for attested launches.
//!
//! The verifier supplies freshly authenticated Context values, a digest of
//! the requesting principal and trusted Unix milliseconds. No appraisal,
//! identity lookup or signing call may hold a ledger transaction open.
//! Store only launch identifiers, counters, times and commitments.

use actr_protocol::verifier::{
    compute::{
        Binding,
        context::{Context, Purpose},
        proofs::{CurrentResult, ResultClaims},
    },
    hash_bytes, hash_json,
};
use anyhow::{Context as _, Result, ensure};
use serde_json::json;
use sqlx::{Acquire, SqliteConnection, SqlitePool};
use std::time::Instant;

type Id = [u8; 16];
type Digest = [u8; 32];
const RUNTIME: &str = "runtime-admission";
const MAX_SESSIONS: i64 = 128;

#[derive(Clone)]
pub(super) struct Ledger(SqlitePool);

/// Consumed before invoking the appraiser. Dropping this token, including on
/// cancellation or restart, never makes the original challenge reusable.
pub(super) struct Pending {
    challenge: Id,
    caller: Digest,
    context: Digest,
    pub(super) previous: Option<Id>,
    pub(super) admission: Option<Id>,
}

struct Keys {
    instance: String,
    facts: Digest,
    scope: String,
    endpoint: Digest,
    context: Digest,
}

impl Keys {
    fn new(ctx: &Context) -> Result<Self> {
        let fields = ctx.fields().map_err(anyhow::Error::msg)?;
        // The stable slice includes the authenticated Realm, registered Actr
        // and key, state, service, assignment, profile, lease and launch.
        let facts = hash_json(
            "actrium/ledger-launch/1",
            json!([
                &fields[3..18],
                hex::encode(ctx.model_digest),
                hex::encode(ctx.archive_digest)
            ]),
        );
        let scope = match ctx.purpose {
            Purpose::RuntimeAdmission => RUNTIME.to_owned(),
            Purpose::ServeSession => hex::encode(ctx.channel_digest),
        };
        let endpoint = hash_json("actrium/ledger-endpoint/1", json!(&fields[18..23]));
        let context = Binding::parse(&fields).map_err(anyhow::Error::msg)?.context;
        Ok(Self {
            instance: ctx.instance_id.to_string(),
            facts,
            scope,
            endpoint,
            context,
        })
    }
}

#[derive(sqlx::FromRow)]
struct Launch {
    deadline: i64,
    ready: Option<Vec<u8>>,
}

#[derive(sqlx::FromRow)]
struct Head {
    endpoint: Vec<u8>,
    caller: Vec<u8>,
    latest: Vec<u8>,
    result: Option<Vec<u8>>,
    revoked: bool,
}

#[derive(sqlx::FromRow)]
struct Grant {
    id: Vec<u8>,
    issued: i64,
    expires: i64,
    generation: i64,
    parent: Option<Vec<u8>>,
}

impl Grant {
    fn id(&self) -> Result<Id> {
        Ok(self.id.as_slice().try_into()?)
    }

    fn live(&self, now: i64) -> Result<()> {
        ensure!(
            self.issued <= now && now < self.expires,
            "inactive compute grant"
        );
        Ok(())
    }
}

fn integer(n: u64) -> Result<i64> {
    Ok(n.try_into()?)
}

// Waiting for a pooled connection or a SQLite writer consumes validity.
// Use the verifier's sampled time for the persistent rollback watermark,
// and a monotonic lower bound on the time at execution for deadline checks.
fn at_execution(sampled: i64, start: Instant) -> Result<i64> {
    sampled
        .checked_add(start.elapsed().as_millis().try_into()?)
        .context("ledger clock overflow")
}

impl Ledger {
    pub(super) async fn open(pool: SqlitePool) -> Result<Self> {
        let mut tx = pool.begin_with("BEGIN IMMEDIATE").await?;
        sqlx::raw_sql(
            "CREATE TABLE IF NOT EXISTS compute_v1_launch (
                instance TEXT PRIMARY KEY NOT NULL, service TEXT NOT NULL,
                assignment BLOB NOT NULL, generation INTEGER NOT NULL, facts BLOB NOT NULL,
                deadline INTEGER NOT NULL, observed INTEGER NOT NULL,
                retired INTEGER NOT NULL DEFAULT 0, ready BLOB,
                UNIQUE(service, generation)
            );
            CREATE TABLE IF NOT EXISTS compute_v1_challenge (
                id BLOB PRIMARY KEY NOT NULL, nonce_hash BLOB UNIQUE NOT NULL,
                instance TEXT NOT NULL REFERENCES compute_v1_launch(instance),
                scope TEXT NOT NULL, context BLOB NOT NULL, caller BLOB NOT NULL,
                created INTEGER NOT NULL, deadline INTEGER NOT NULL,
                consumed INTEGER NOT NULL DEFAULT 0, previous BLOB, parent BLOB,
                result BLOB UNIQUE, issued INTEGER, expires INTEGER, generation INTEGER,
                evidence BLOB UNIQUE, assessment BLOB
            );
            CREATE TABLE IF NOT EXISTS compute_v1_scope (
                instance TEXT NOT NULL REFERENCES compute_v1_launch(instance),
                scope TEXT NOT NULL, endpoint BLOB NOT NULL, caller BLOB NOT NULL,
                latest BLOB NOT NULL REFERENCES compute_v1_challenge(id),
                result BLOB REFERENCES compute_v1_challenge(result),
                revoked INTEGER NOT NULL DEFAULT 0, PRIMARY KEY(instance,scope)
            );",
        )
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(Self(pool))
    }

    /// Called only for an authoritative ASP assignment. A new generation
    /// fences all earlier instances for the Service, including pending work.
    pub(super) async fn register(
        &self,
        ctx: &Context,
        live_until_ms: u64,
        now_ms: u64,
    ) -> Result<()> {
        let keys = Keys::new(ctx)?;
        let now = integer(now_ms)?;
        let until = integer(live_until_ms)?;
        ensure!(now > 0 && until > now, "expired launch");
        let start = Instant::now();
        let mut tx = self.0.begin_with("BEGIN IMMEDIATE").await?;
        ensure!(
            until > at_execution(now, start)?,
            "launch expired while queued"
        );
        let service = ctx.service_id.to_string();
        let generation = integer(ctx.lease_generation)?;
        let last: Option<(i64, i64)> = sqlx::query_as(
            "SELECT generation,observed FROM compute_v1_launch WHERE service=?
             ORDER BY generation DESC LIMIT 1",
        )
        .bind(&service)
        .fetch_optional(&mut *tx)
        .await?;
        if let Some((prior, observed)) = last {
            ensure!(
                generation >= prior && now >= observed,
                "stale launch generation"
            );
            if generation == prior {
                // Repeated registration is not a lease renewal.
                let matched = sqlx::query(
                    "UPDATE compute_v1_launch SET observed=?
                     WHERE instance=? AND service=? AND generation=? AND facts=?
                     AND retired=0 AND deadline=? AND deadline>?",
                )
                .bind(now)
                .bind(keys.instance)
                .bind(service)
                .bind(generation)
                .bind(keys.facts.as_slice())
                .bind(until)
                .bind(now)
                .execute(&mut *tx)
                .await?;
                ensure!(matched.rows_affected() == 1, "conflicting registration");
                tx.commit().await?;
                return Ok(());
            }
            sqlx::query(
                "UPDATE compute_v1_launch SET retired=1,ready=NULL WHERE service=? AND retired=0",
            )
            .bind(&service)
            .execute(&mut *tx)
            .await?;
        }
        sqlx::query(
            "INSERT INTO compute_v1_launch
                (instance,service,assignment,generation,facts,deadline,observed)
             VALUES(?,?,?,?,?,?,?)",
        )
        .bind(keys.instance)
        .bind(service)
        .bind(ctx.deployment_digest.as_slice())
        .bind(generation)
        .bind(keys.facts.as_slice())
        .bind(until)
        .bind(now)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(())
    }

    /// Retain attempted consumption and the launch's trusted time high-water
    /// mark even if subsequent validation fails. The operation itself uses a
    /// savepoint so a failed publication cannot partially advance a pointer.
    async fn checked<T>(
        &self,
        ctx: &Context,
        now_ms: u64,
        consume: bool,
        op: impl AsyncFnOnce(&mut SqliteConnection, &Keys, &Launch, i64) -> Result<T>,
    ) -> Result<T> {
        let start = Instant::now();
        let mut tx = self.0.begin_with("BEGIN IMMEDIATE").await?;
        if consume {
            let row =
                sqlx::query("UPDATE compute_v1_challenge SET consumed=1 WHERE id=? AND consumed=0")
                    .bind(ctx.challenge_id.as_slice())
                    .execute(&mut *tx)
                    .await?;
            ensure!(row.rows_affected() == 1, "unknown or consumed challenge");
        }
        let result = async {
            let sampled = integer(now_ms)?;
            let keys = Keys::new(ctx)?;
            let now = at_execution(sampled, start)?;
            let launch = sqlx::query_as::<_, Launch>(
                "UPDATE compute_v1_launch SET observed=?,
                    retired=CASE WHEN deadline<=? THEN 1 ELSE 0 END
                 WHERE instance=? AND facts=? AND retired=0 AND observed<=?
                 RETURNING deadline,ready",
            )
            .bind(sampled)
            .bind(now)
            .bind(&keys.instance)
            .bind(keys.facts.as_slice())
            .bind(sampled)
            .fetch_optional(&mut *tx)
            .await?
            .context("inactive or changed launch")?;
            ensure!(now < launch.deadline, "expired launch");
            let mut changes = tx.begin().await?;
            let now = at_execution(sampled, start)?;
            ensure!(now < launch.deadline, "expired launch");
            let output = op(&mut changes, &keys, &launch, now).await;
            if output.is_ok() {
                changes.commit().await?;
            } else {
                changes.rollback().await?;
            }
            output
        }
        .await;
        tx.commit().await?;
        result
    }

    /// Require a freshly authenticated lease for this exact launch.
    pub(super) async fn heartbeat(
        &self,
        ctx: &Context,
        live_until_ms: u64,
        now_ms: u64,
    ) -> Result<()> {
        self.checked(ctx, now_ms, false, async |db, k, launch, _| {
            let until = integer(live_until_ms)?;
            ensure!(until >= launch.deadline, "lease deadline regressed");
            sqlx::query("UPDATE compute_v1_launch SET deadline=? WHERE instance=?")
                .bind(until)
                .bind(&k.instance)
                .execute(db)
                .await?;
            Ok(())
        })
        .await
    }

    async fn head(db: &mut SqliteConnection, k: &Keys) -> Result<Option<Head>> {
        let h = sqlx::query_as::<_, Head>(
            "SELECT endpoint,caller,latest,result,revoked FROM compute_v1_scope
             WHERE instance=? AND scope=?",
        )
        .bind(&k.instance)
        .bind(&k.scope)
        .fetch_optional(db)
        .await?;
        if let Some(h) = &h {
            ensure!(
                !h.revoked && h.endpoint == k.endpoint,
                "revoked or substituted channel"
            );
        }
        Ok(h)
    }

    async fn grant(db: &mut SqliteConnection, id: &[u8], now: i64) -> Result<Grant> {
        let grant = sqlx::query_as::<_, Grant>(
            "SELECT result AS id,issued,expires,generation,parent
             FROM compute_v1_challenge WHERE result=?",
        )
        .bind(id)
        .fetch_one(db)
        .await?;
        grant.live(now)?;
        Ok(grant)
    }

    async fn parent(
        db: &mut SqliteConnection,
        k: &Keys,
        l: &Launch,
        now: i64,
    ) -> Result<Option<Grant>> {
        if k.scope == RUNTIME {
            return Ok(None);
        }
        let ready = l.ready.as_deref().context("model not ready")?;
        let grant = sqlx::query_as::<_, Grant>(
            "SELECT c.result AS id,c.issued,c.expires,c.generation,c.parent
             FROM compute_v1_scope s JOIN compute_v1_challenge c ON c.result=s.result
             WHERE s.instance=? AND s.scope=? AND s.revoked=0 AND s.result=?",
        )
        .bind(&k.instance)
        .bind(RUNTIME)
        .bind(ready)
        .fetch_optional(db)
        .await?
        .context("admission superseded")?;
        grant.live(now)?;
        Ok(Some(grant))
    }

    /// Only the trusted launcher may report successful verification and
    /// publication of the model already bound in the admission's launch facts.
    pub(super) async fn mark_ready(
        &self,
        ctx: &Context,
        admission_id: Id,
        now_ms: u64,
    ) -> Result<()> {
        ensure!(
            ctx.purpose == Purpose::RuntimeAdmission,
            "runtime admission required"
        );
        self.checked(ctx, now_ms, false, async |db, k, _, now| {
            let h = Self::head(db, k).await?.context("admission missing")?;
            ensure!(
                h.result.as_deref() == Some(admission_id.as_slice()),
                "wrong admission"
            );
            Self::grant(db, &admission_id, now).await?;
            sqlx::query("UPDATE compute_v1_launch SET ready=? WHERE instance=?")
                .bind(admission_id.as_slice())
                .bind(&k.instance)
                .execute(db)
                .await?;
            Ok(())
        })
        .await
    }

    pub(super) async fn issue(&self, ctx: &Context, caller: Digest, now_ms: u64) -> Result<()> {
        self.checked(ctx, now_ms, false, async |db, k, l, now| {
            let deadline = integer(ctx.expires_at_ms)?;
            ensure!(
                caller != [0; 32]
                    && ctx.challenge_id != [0; 16]
                    && deadline > now
                    && deadline - now <= 120_000,
                "invalid challenge"
            );
            let parent = Self::parent(db, k, l, now).await?;
            let admission = parent.as_ref().map(|g| g.id.as_slice());
            let old = Self::head(db, k).await?;
            if let Some(old) = &old {
                ensure!(old.caller == caller, "different scope owner");
            }
            let previous = old.as_ref().and_then(|h| h.result.as_deref());
            if let Some(previous) = previous {
                let g = Self::grant(db, previous, now).await?;
                ensure!(g.parent.as_deref() == admission, "old admission");
            } else if let Some(admission) = admission {
                // Count both admitted channels and reserved challenges,
                // including appraisal/signing work still in flight.
                let occupied: i64 = sqlx::query_scalar(
                    "SELECT COUNT(*) FROM compute_v1_scope s
                     JOIN compute_v1_challenge p ON p.id=s.latest
                     LEFT JOIN compute_v1_challenge g ON g.result=s.result
                     WHERE s.instance=? AND s.scope!=? AND s.revoked=0 AND
                       ((p.parent=? AND p.result IS NULL AND p.deadline>?) OR
                        (g.parent=? AND g.expires>?))",
                )
                .bind(&k.instance)
                .bind(&k.scope)
                .bind(admission)
                .bind(now)
                .bind(admission)
                .bind(now)
                .fetch_one(&mut *db)
                .await?;
                ensure!(occupied < MAX_SESSIONS, "session capacity exhausted");
            }
            sqlx::query(
                "INSERT INTO compute_v1_challenge
                (id,nonce_hash,instance,scope,context,caller,created,deadline,previous,parent)
                VALUES(?,?,?,?,?,?,?,?,?,?)",
            )
            .bind(ctx.challenge_id.as_slice())
            .bind(hash_bytes(&ctx.nonce).to_vec())
            .bind(&k.instance)
            .bind(&k.scope)
            .bind(k.context.as_slice())
            .bind(caller.as_slice())
            .bind(integer(now_ms)?)
            .bind(deadline)
            .bind(previous)
            .bind(admission)
            .execute(&mut *db)
            .await?;
            sqlx::query(
                "INSERT INTO compute_v1_scope(instance,scope,endpoint,caller,latest)
                VALUES(?,?,?,?,?) ON CONFLICT(instance,scope) DO UPDATE SET latest=excluded.latest",
            )
            .bind(&k.instance)
            .bind(&k.scope)
            .bind(k.endpoint.as_slice())
            .bind(caller.as_slice())
            .bind(ctx.challenge_id.as_slice())
            .execute(db)
            .await?;
            Ok(())
        })
        .await
    }

    /// A known challenge is burned even if the submitted context, caller or
    /// nonce is wrong. Authentication of the transport precedes this step.
    pub(super) async fn consume(
        &self,
        ctx: &Context,
        caller: Digest,
        now_ms: u64,
    ) -> Result<Pending> {
        self.checked(ctx, now_ms, true, async |db, k, l, now| {
            let row: (Option<Vec<u8>>, Option<Vec<u8>>) = sqlx::query_as(
                "SELECT previous,parent FROM compute_v1_challenge
                 WHERE id=? AND context=? AND caller=? AND deadline>?",
            )
            .bind(ctx.challenge_id.as_slice())
            .bind(k.context.as_slice())
            .bind(caller.as_slice())
            .bind(now)
            .fetch_optional(&mut *db)
            .await?
            .context("wrong challenge owner or binding")?;
            let pending = Pending {
                challenge: ctx.challenge_id,
                caller,
                context: k.context,
                previous: row.0.as_deref().map(Id::try_from).transpose()?,
                admission: row.1.as_deref().map(Id::try_from).transpose()?,
            };
            Self::validate(db, k, l, now, &pending, ctx).await?;
            Ok(pending)
        })
        .await
    }

    async fn validate(
        db: &mut SqliteConnection,
        k: &Keys,
        l: &Launch,
        now: i64,
        p: &Pending,
        ctx: &Context,
    ) -> Result<(i64, Option<Grant>, i64)> {
        ensure!(
            ctx.challenge_id == p.challenge && k.context == p.context,
            "different challenge"
        );
        let h = Self::head(db, k).await?.context("unknown channel")?;
        ensure!(
            h.caller == p.caller
                && h.latest == p.challenge
                && h.result.as_deref() == p.previous.as_ref().map(Id::as_slice),
            "newer challenge or grant"
        );
        let created: i64 = sqlx::query_scalar(
            "SELECT created FROM compute_v1_challenge
             WHERE id=? AND consumed=1 AND result IS NULL AND deadline>? AND caller=? AND context=?
               AND previous IS ? AND parent IS ?",
        )
        .bind(p.challenge.as_slice())
        .bind(now)
        .bind(p.caller.as_slice())
        .bind(p.context.as_slice())
        .bind(p.previous.as_ref().map(Id::as_slice))
        .bind(p.admission.as_ref().map(Id::as_slice))
        .fetch_optional(&mut *db)
        .await?
        .context("expired or changed challenge")?;
        let parent = Self::parent(db, k, l, now).await?;
        ensure!(
            p.admission == parent.as_ref().map(Grant::id).transpose()?,
            "changed admission"
        );
        let previous = if let Some(id) = p.previous {
            Some(Self::grant(db, &id, now).await?)
        } else {
            None
        };
        let bound = parent.map_or(l.deadline, |g| g.expires.min(l.deadline));
        Ok((created, previous, bound))
    }

    /// Check again after appraisal, before sending anything to the Signer.
    pub(super) async fn recheck(&self, p: &Pending, ctx: &Context, now_ms: u64) -> Result<()> {
        self.checked(ctx, now_ms, false, async |db, k, l, now| {
            Self::validate(db, k, l, now, p, ctx).await?;
            Ok(())
        })
        .await
    }

    /// The caller must verify the returned Realm signature over these exact
    /// claims and the assessment (including previous and admission) first.
    pub(super) async fn commit(
        &self,
        p: Pending,
        ctx: &Context,
        claims: &ResultClaims,
        now_ms: u64,
    ) -> Result<()> {
        self.checked(ctx, now_ms, false, async |db, k, l, now| {
            let (created, previous, bound) = Self::validate(db, k, l, now, &p, ctx).await?;
            claims.signing_input(ctx).map_err(anyhow::Error::msg)?;
            let issued = integer(claims.issued_at_ms)?;
            let expires = integer(claims.not_after_ms)?;
            let generation = integer(claims.revocation_generation)?;
            let ttl = if k.scope == RUNTIME { 600_000 } else { 120_000 };
            ensure!(
                created <= issued
                    && issued <= now
                    && now < expires
                    && expires <= bound
                    && expires - issued <= ttl,
                "result outside authorization window"
            );
            if let Some(g) = previous {
                ensure!(
                    issued > g.issued && expires > g.expires && generation == g.generation,
                    "renewal must extend the active authorization"
                );
            }
            let updated = sqlx::query(
                "UPDATE compute_v1_challenge SET result=?, issued=?, expires=?,
                     generation=?, evidence=?, assessment=?
                 WHERE id=? AND consumed=1 AND result IS NULL",
            )
            .bind(claims.id.as_slice())
            .bind(issued)
            .bind(expires)
            .bind(generation)
            .bind(claims.evidence_digest.as_slice())
            .bind(claims.assessment_digest.as_slice())
            .bind(p.challenge.as_slice())
            .execute(&mut *db)
            .await?;
            ensure!(updated.rows_affected() == 1, "challenge already committed");
            let changed = sqlx::query(
                "UPDATE compute_v1_scope SET result=?
                WHERE instance=? AND scope=? AND latest=? AND result IS ? AND revoked=0",
            )
            .bind(claims.id.as_slice())
            .bind(&k.instance)
            .bind(&k.scope)
            .bind(p.challenge.as_slice())
            .bind(p.previous.as_ref().map(Id::as_slice))
            .execute(&mut *db)
            .await?;
            ensure!(changed.rows_affected() == 1, "lost publication race");
            if k.scope == RUNTIME {
                // Every serving grant belongs to an exact admission, including
                // across renewal. The launcher has to reconfirm model readiness.
                sqlx::query("UPDATE compute_v1_launch SET ready=NULL WHERE instance=?")
                    .bind(&k.instance)
                    .execute(db)
                    .await?;
            }
            Ok(())
        })
        .await
    }

    pub(super) async fn current(&self, ctx: &Context, now_ms: u64) -> Result<CurrentResult> {
        self.checked(ctx, now_ms, false, async |db, k, l, now| {
            let h = Self::head(db, k).await?.context("unknown channel")?;
            let g = Self::grant(db, h.result.as_deref().context("no active grant")?, now).await?;
            let parent = Self::parent(db, k, l, now).await?;
            ensure!(
                g.parent.as_deref() == parent.as_ref().map(|v| v.id.as_slice()),
                "stale parent"
            );
            let bound = parent.map_or(l.deadline, |v| v.expires.min(l.deadline));
            ensure!(g.expires <= bound, "grant exceeds live authority");
            Ok(CurrentResult {
                id: g.id()?,
                revocation_generation: g.generation.try_into()?,
                deadline_ms: g.expires.try_into()?,
            })
        })
        .await
    }

    pub(super) async fn revoke_session(&self, ctx: &Context, id: Id, now_ms: u64) -> Result<()> {
        ensure!(
            ctx.purpose == Purpose::ServeSession,
            "serving channel required"
        );
        self.checked(ctx, now_ms, false, async |db, k, _, _| {
            let changed = sqlx::query(
                "UPDATE compute_v1_scope SET revoked=1
                 WHERE instance=? AND scope=? AND endpoint=? AND result=?",
            )
            .bind(&k.instance)
            .bind(&k.scope)
            .bind(k.endpoint.as_slice())
            .bind(id.as_slice())
            .execute(db)
            .await?;
            ensure!(changed.rows_affected() == 1, "unknown or superseded grant");
            Ok(())
        })
        .await
    }

    pub(super) async fn invalidate(&self, ctx: &Context, now_ms: u64) -> Result<()> {
        let keys = Keys::new(ctx)?;
        let changed = sqlx::query(
            "UPDATE compute_v1_launch SET retired=1,ready=NULL,observed=max(observed,?)
            WHERE instance=? AND facts=?",
        )
        .bind(integer(now_ms)?)
        .bind(keys.instance)
        .bind(keys.facts.as_slice())
        .execute(&self.0)
        .await?;
        ensure!(changed.rows_affected() == 1, "unknown or mismatched launch");
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use actr_protocol::verifier::{ActrStateRef, principal_id};
    use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions};
    use uuid::Uuid;

    const CALLER: Digest = [99; 32];

    async fn open(file: &tempfile::NamedTempFile) -> Ledger {
        let opts = SqliteConnectOptions::new()
            .filename(file.path())
            .foreign_keys(true);
        let pool = SqlitePoolOptions::new()
            .max_connections(4)
            .connect_with(opts)
            .await
            .unwrap();
        Ledger::open(pool).await.unwrap()
    }

    fn launch() -> Context {
        let realm = "k7m2q9xh@demo.example";
        Context {
            challenge_id: [1; 16],
            nonce: [2; 32],
            realm: realm.into(),
            subject: ActrStateRef {
                actr_id: format!("2af01.{realm}"),
                principal_id: principal_id(realm, "alice"),
                revision: 12,
                actr_state_digest: vec![3; 32].into(),
            },
            actr_key_digest: [4; 32],
            instance_id: Uuid::new_v4(),
            service_id: Uuid::new_v4(),
            deployment_revision: 17,
            lease_generation: 8,
            profile_sequence: 5,
            policy_digest: [5; 32],
            deployment_digest: [6; 32],
            reference_digest: [7; 32],
            launch_digest: [8; 32],
            audience: "launcher.test".into(),
            purpose: Purpose::RuntimeAdmission,
            model_digest: [9; 32],
            archive_digest: [10; 32],
            recipient_key_digest: [11; 32],
            channel_digest: [12; 32],
            expires_at_ms: 10_000,
        }
    }

    fn next(ctx: &Context, n: u8) -> Context {
        Context {
            challenge_id: [n; 16],
            nonce: [n; 32],
            ..ctx.clone()
        }
    }

    fn session(ctx: &Context, n: u8) -> Context {
        Context {
            audience: "client.test".into(),
            purpose: Purpose::ServeSession,
            channel_digest: [n; 32],
            recipient_key_digest: [13; 32],
            ..next(ctx, n)
        }
    }

    fn claims(ctx: &Context, now: u64, until: u64) -> ResultClaims {
        ResultClaims {
            id: ctx.challenge_id,
            revocation_generation: 3,
            issued_at_ms: now,
            not_after_ms: until,
            evidence_digest: hash_bytes(&ctx.nonce),
            assessment_digest: [41; 32],
        }
    }

    async fn pending(db: &Ledger, ctx: &Context, now: u64) -> Pending {
        db.issue(ctx, CALLER, now).await.unwrap();
        let p = db.consume(ctx, CALLER, now).await.unwrap();
        db.recheck(&p, ctx, now).await.unwrap();
        p
    }

    async fn grant(db: &Ledger, ctx: &Context, now: u64, until: u64) {
        let p = pending(db, ctx, now).await;
        db.commit(p, ctx, &claims(ctx, now, until), now)
            .await
            .unwrap();
    }

    async fn ready(db: &Ledger, ctx: &Context) {
        db.register(ctx, 1_000_000, 100).await.unwrap();
        grant(db, ctx, 110, 50_000).await;
        db.mark_ready(ctx, ctx.challenge_id, 115).await.unwrap();
    }

    #[tokio::test]
    async fn invalid_attempts_burn_challenges_and_restarts_preserve_tombstones() {
        let file = tempfile::NamedTempFile::new().unwrap();
        let db = open(&file).await;
        let c = launch();
        db.register(&c, 1_000_000, 100).await.unwrap();
        db.register(&c, 1_000_000, 100).await.unwrap();
        for i in 3..=7 {
            let context = next(&c, i);
            db.issue(&context, CALLER, 102).await.unwrap();
            let mut bad = context.clone();
            let mut actor = CALLER;
            match i {
                3 => actor[0] ^= 1,
                4 => bad.nonce[0] ^= 1,
                5 => bad.expires_at_ms += 1,
                6 => bad.channel_digest[1] ^= 1,
                _ => bad.subject.actr_id.clear(),
            }
            assert!(db.consume(&bad, actor, 102).await.is_err());
            assert!(db.consume(&context, CALLER, 102).await.is_err());
            let mut duplicate = next(&c, i + 35);
            duplicate.nonce = context.nonce;
            assert!(db.issue(&duplicate, CALLER, 102).await.is_err());
        }
        // A valid unconsumed challenge may survive a same-state restart.
        let fresh = next(&c, 8);
        db.issue(&fresh, CALLER, 105).await.unwrap();
        db.0.close().await;
        let db = open(&file).await;
        let dropped = db.consume(&fresh, CALLER, 106).await.unwrap();
        assert!(dropped.previous.is_none());
        db.0.close().await;
        let db = open(&file).await;
        assert!(db.consume(&fresh, CALLER, 107).await.is_err());
        assert!(db.issue(&fresh, CALLER, 107).await.is_err());
        let expired = next(&c, 9);
        db.issue(&expired, CALLER, 108).await.unwrap();
        assert!(
            db.consume(&expired, CALLER, expired.expires_at_ms)
                .await
                .is_err()
        );
        assert!(db.consume(&expired, CALLER, 109).await.is_err());
    }

    #[tokio::test]
    async fn concurrent_consumption_and_delayed_signatures_have_one_winner() {
        let file = tempfile::NamedTempFile::new().unwrap();
        let db = open(&file).await;
        let peer = open(&file).await;
        let c = launch();
        db.register(&c, 100_000, 100).await.unwrap();
        db.issue(&c, CALLER, 101).await.unwrap();
        let other = c.clone();
        let task = tokio::spawn(async move { peer.consume(&other, CALLER, 102).await });
        let left = db.consume(&c, CALLER, 102).await;
        let right = task.await.unwrap();
        assert_ne!(left.is_ok(), right.is_ok());
        let p = left.or(right).unwrap();
        db.recheck(&p, &c, 103).await.unwrap();
        let replacement = next(&c, 3);
        let new = pending(&db, &replacement, 105).await;
        assert!(db.recheck(&p, &c, 106).await.is_err());
        db.commit(new, &replacement, &claims(&replacement, 107, 3000), 107)
            .await
            .unwrap();
        assert!(db.commit(p, &c, &claims(&c, 104, 4000), 108).await.is_err());
        assert_eq!(
            db.current(&c, 109).await.unwrap().id,
            replacement.challenge_id
        );
        let renewal = next(&c, 4);
        let p = pending(&db, &renewal, 110).await;
        assert_eq!(p.previous, Some(replacement.challenge_id));
        assert!(
            db.commit(p, &renewal, &claims(&renewal, 111, 4000), 3000)
                .await
                .is_err()
        );
        assert!(db.current(&c, 2999).await.is_err());
        assert!(db.issue(&next(&c, 5), CALLER, 3001).await.is_err());
    }

    #[tokio::test]
    async fn channels_require_verified_model_and_exact_live_parent() {
        let file = tempfile::NamedTempFile::new().unwrap();
        let db = open(&file).await;
        let c = launch();
        let first = session(&c, 3);
        db.register(&c, 100_000, 100).await.unwrap();
        assert!(db.issue(&first, CALLER, 101).await.is_err());
        grant(&db, &c, 102, 5000).await;
        assert!(db.issue(&first, CALLER, 103).await.is_err());
        assert!(db.mark_ready(&c, [3; 16], 103).await.is_err());
        let mut wrong = c.clone();
        wrong.model_digest[0] ^= 1;
        assert!(db.mark_ready(&wrong, c.challenge_id, 104).await.is_err());
        db.mark_ready(&c, c.challenge_id, 105).await.unwrap();
        db.mark_ready(&c, c.challenge_id, 105).await.unwrap();
        let p = pending(&db, &first, 110).await;
        assert_eq!(p.admission, Some(c.challenge_id));
        assert!(
            db.commit(p, &first, &claims(&first, 111, 5001), 111)
                .await
                .is_err()
        );
        let second = session(&c, 4);
        grant(&db, &second, 112, 3000).await;
        let third = session(&c, 5);
        let p = pending(&db, &third, 114).await;
        let admission = next(&c, 6);
        grant(&db, &admission, 116, 6000).await;
        assert!(db.current(&second, 117).await.is_err());
        db.mark_ready(&admission, admission.challenge_id, 118)
            .await
            .unwrap();
        assert!(db.current(&second, 119).await.is_err());
        assert!(db.recheck(&p, &third, 120).await.is_err());
        assert!(
            db.commit(p, &third, &claims(&third, 115, 1200), 121)
                .await
                .is_err()
        );
        assert!(db.issue(&next(&second, 7), CALLER, 122).await.is_err());
        grant(&db, &session(&admission, 8), 123, 2000).await;
    }

    #[tokio::test]
    async fn revoked_channels_stay_closed_across_restart_while_siblings_renew() {
        let file = tempfile::NamedTempFile::new().unwrap();
        let db = open(&file).await;
        let c = launch();
        ready(&db, &c).await;
        let a = session(&c, 3);
        let b = session(&c, 4);
        grant(&db, &a, 120, 4000).await;
        grant(&db, &b, 121, 4000).await;
        let a2 = next(&a, 5);
        let p = pending(&db, &a2, 123).await;
        db.revoke_session(&a, a.challenge_id, 125).await.unwrap();
        db.revoke_session(&a, a.challenge_id, 125).await.unwrap();
        assert!(
            db.commit(p, &a2, &claims(&a2, 124, 5000), 126)
                .await
                .is_err()
        );
        db.0.close().await;
        let db = open(&file).await;
        assert!(db.current(&a, 127).await.is_err());
        assert!(db.issue(&next(&a, 6), CALLER, 128).await.is_err());
        assert!(db.revoke_session(&b, a.challenge_id, 129).await.is_err());
        let b2 = next(&b, 7);
        grant(&db, &b2, 130, 5000).await;
        assert!(db.revoke_session(&b, b.challenge_id, 131).await.is_err());
        assert_eq!(db.current(&b2, 131).await.unwrap().id, b2.challenge_id);
        db.invalidate(&c, 132).await.unwrap();
        db.invalidate(&c, 132).await.unwrap();
        assert!(db.current(&b2, 133).await.is_err());
        assert!(db.current(&c, 133).await.is_err());
        assert!(db.register(&c, 1_000_000, 134).await.is_err());
    }

    #[tokio::test]
    async fn identity_replacement_expiry_and_generation_fencing_survive_restart() {
        let file = tempfile::NamedTempFile::new().unwrap();
        let db = open(&file).await;
        let c = launch();
        ready(&db, &c).await;
        for change in [
            |x: &mut Context| x.subject.revision += 1,
            |x: &mut Context| x.actr_key_digest[0] ^= 1,
            |x: &mut Context| x.profile_sequence += 1,
            |x: &mut Context| x.policy_digest[0] ^= 1,
            |x: &mut Context| x.deployment_digest[0] ^= 1,
            |x: &mut Context| x.reference_digest[0] ^= 1,
            |x: &mut Context| x.launch_digest[0] ^= 1,
            |x: &mut Context| x.service_id = Uuid::new_v4(),
            |x: &mut Context| x.instance_id = Uuid::new_v4(),
            |x: &mut Context| x.archive_digest[0] ^= 1,
            |x: &mut Context| x.model_digest[0] ^= 1,
            |x: &mut Context| x.lease_generation += 1,
        ] {
            let mut changed = c.clone();
            change(&mut changed);
            assert!(db.current(&changed, 120).await.is_err());
            assert!(db.heartbeat(&changed, 2_000_000, 120).await.is_err());
        }
        let wait = next(&c, 3);
        let p = pending(&db, &wait, 130).await;
        let mut newer = next(&c, 4);
        newer.instance_id = Uuid::new_v4();
        assert!(db.register(&newer, 1500, 131).await.is_err());
        newer.lease_generation += 1;
        db.register(&newer, 1500, 132).await.unwrap();
        assert!(
            db.commit(p, &wait, &claims(&wait, 131, 60_000), 133)
                .await
                .is_err()
        );
        db.heartbeat(&newer, 3000, 1400).await.unwrap();
        db.heartbeat(&newer, 3000, 1500).await.unwrap();
        assert!(db.heartbeat(&newer, 4000, 3000).await.is_err());
        db.0.close().await;
        let db = open(&file).await;
        assert!(db.heartbeat(&newer, 4000, 1600).await.is_err());
        assert!(db.register(&c, 1_000_000, 3100).await.is_err());
        assert!(db.current(&c, 3101).await.is_err());
    }

    #[tokio::test]
    async fn waiting_for_a_writer_cannot_extend_a_challenge() {
        let file = tempfile::NamedTempFile::new().unwrap();
        let db = open(&file).await;
        let c = launch();
        db.register(&c, 100_000, 100).await.unwrap();
        db.issue(&c, CALLER, 101).await.unwrap();
        let lock = db.0.begin_with("BEGIN IMMEDIATE").await.unwrap();
        let (result, ()) = tokio::join!(db.consume(&c, CALLER, c.expires_at_ms - 10), async {
            tokio::time::sleep(std::time::Duration::from_millis(40)).await;
            lock.commit().await.unwrap();
        });
        assert!(result.is_err());
        assert!(db.consume(&c, CALLER, c.expires_at_ms - 10).await.is_err());
    }

    #[tokio::test]
    async fn failed_publication_keeps_the_predecessor_but_spends_the_challenge() {
        let file = tempfile::NamedTempFile::new().unwrap();
        let db = open(&file).await;
        let c = launch();
        ready(&db, &c).await;
        for n in 3..=6 {
            let renewal = next(&c, n);
            let p = pending(&db, &renewal, 200).await;
            let mut result = claims(&renewal, 200, 60_000);
            match n {
                3 => result.evidence_digest = hash_bytes(&c.nonce),
                4 => result.revocation_generation += 1,
                5 => result.not_after_ms = 50_000,
                _ => result.id = c.challenge_id,
            }
            assert!(db.commit(p, &renewal, &result, 200).await.is_err());
            assert!(db.consume(&renewal, CALLER, 200).await.is_err());
            assert_eq!(db.current(&c, 200).await.unwrap().id, c.challenge_id);
        }
        let untouched = session(&c, 8);
        grant(&db, &untouched, 201, 1000).await;
    }

    #[tokio::test]
    async fn simultaneous_sessions_are_bounded_and_capacity_recovers() {
        let file = tempfile::NamedTempFile::new().unwrap();
        let db = open(&file).await;
        let c = launch();
        ready(&db, &c).await;
        for n in 3..=130 {
            grant(&db, &session(&c, n), 120, 2000).await;
        }
        let extra = session(&c, 131);
        assert!(db.issue(&extra, CALLER, 121).await.is_err());
        let first = session(&c, 3);
        db.revoke_session(&first, first.challenge_id, 122)
            .await
            .unwrap();
        grant(&db, &extra, 123, 3000).await;
        assert!(db.issue(&session(&c, 132), CALLER, 124).await.is_err());
        db.issue(&session(&c, 132), CALLER, 2000).await.unwrap();
    }
}
