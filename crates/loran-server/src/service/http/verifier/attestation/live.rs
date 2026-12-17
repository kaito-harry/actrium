//! Opt-in, authenticated Verifier for one operator-approved ASP Service.
//! Use a private loopback listener behind a confidential transport. A public
//! build has no hardware dependency, injected provider or routes by default.
use super::{
    identity::{self, Expected, LiveIdentity},
    ledger::Ledger,
    profile,
    provider::{AttestationProvider, Evaluation, Policy},
    slots::Slots,
};
use actr_protocol::{
    AIdCredential,
    app_profile::jcs,
    prost::Message,
    verifier::{
        check_proof,
        compute::{
            POLICY_VERSION, TICKET_DOMAIN,
            context::{Context as Transcript, Purpose},
            execution::{Challenge, Deployment, Grant, Launch, Registration},
            proofs::{Possession, ResultClaims, challenge_input, verify_challenge},
            receipt::{Assessment, Permission},
            transport::{MAX_WIRE_BYTES, Request, Response, Scope},
        },
        decode_digest, hash_bytes, hash_json, now_ms,
    },
};
use anyhow::{Context as _, Result, bail, ensure};
use axum::{
    Router,
    body::Bytes,
    extract::{DefaultBodyLimit, Path, State},
    http::StatusCode,
    routing::post,
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use ed25519_dalek::VerifyingKey;
use issuer::app_profile::AppProfiles;
use loran_asp::{
    protocol::{accelerator::Owner, local::SignedRelease},
    store::Store,
};
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::SqlitePool;
use std::{sync::Arc, time::Duration};
use tokio::sync::{Mutex, Semaphore};
use uuid::Uuid;

/// Local boot inputs. Never deserialize these from a launcher request.
pub struct Settings {
    pub operator: VerifyingKey,
    pub deployment: Deployment,
    pub deployment_signature: [u8; 64],
    pub release: SignedRelease,
    pub profile: Vec<u8>,
    pub policy: Policy,
    pub profiles: AppProfiles,
    pub allow_development_credentials: bool,
    pub provider: Arc<dyn AttestationProvider>,
    pub asp: Arc<Store>,
    pub identities: SqlitePool,
    pub records: SqlitePool,
}
struct Service {
    settings: Settings,
    slots: Slots,
    ledger: Ledger,
    scope: Scope,
    launcher: VerifyingKey,
    signer: VerifyingKey,
    active: Mutex<Option<Arc<Active>>>,
    appraisals: Semaphore,
}
struct Active {
    launch: Launch,
    registration: Registration,
    owner: Owner,
    credential: Mutex<Vec<u8>>,
    seed: Transcript,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Register {
    launch: Launch,
    credential: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Begin {
    instance: Uuid,
    peer_dh: Option<[u8; 32]>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Evidence {
    instance: Uuid,
    challenge: Challenge,
    challenge_signature: String,
    actor_signature: String,
    credential: String,
    guest_signature: String,
    peer_signature: Option<String>,
    launcher_signature: String,
    frame: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Lookup {
    instance: Uuid,
    challenge: Challenge,
    id: [u8; 16],
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct End {
    instance: Uuid,
}

fn raw_hex(s: &str) -> Result<Vec<u8>> {
    ensure!(!s.is_empty() && s.len() <= 131072, "invalid proof length");
    let b = hex::decode(s)?;
    ensure!(s == hex::encode(&b), "noncanonical proof");
    Ok(b)
}
fn key(raw: &[u8; 32]) -> Result<VerifyingKey> {
    let k = VerifyingKey::from_bytes(raw)?;
    ensure!(!k.is_weak(), "weak key");
    Ok(k)
}
fn checked<T>(r: std::result::Result<T, &'static str>) -> Result<T> {
    r.map_err(anyhow::Error::msg)
}
fn challenge(expiry: u64, peer_dh: Option<[u8; 32]>) -> Challenge {
    Challenge {
        id: rand::random(),
        nonce: rand::random(),
        expires_ms: expiry.min(now_ms() + 118_000),
        peer_dh,
    }
}
fn owner(d: &Deployment, l: &Launch) -> Owner {
    Owner {
        pool_id: d.pool,
        slot: 0,
        service_id: d.service,
        operation_id: l.operation,
        instance_id: l.instance,
        revision: l.revision,
        release_digest: d.archive,
    }
}

pub async fn router(settings: Settings) -> Result<Router> {
    let d = &settings.deployment;
    let now = now_ms();
    checked(d.verify(&settings.operator, &settings.deployment_signature, now))?;
    let p = &settings.policy;
    let digest = checked(d.digest())?;
    let r = settings
        .release
        .verify(
            &settings.operator,
            d.pool,
            settings.profiles.provider_id(),
            now,
        )?
        .release();
    ensure!(
        d.service == r.service_id
            && d.release == r.digest()?
            && d.expires_ms <= r.expires_ms
            && d.realm
                .split_once('@')
                .is_some_and(|(_, host)| host == settings.profiles.provider_id())
            && r.public_only
            && r.policy == POLICY_VERSION
            && decode_digest(&r.package.service.sha256) == Some(d.archive)
            && decode_digest(&r.manifest_sha256) == Some(d.manifest)
            && decode_digest(&r.model_sha256) == Some(d.model)
            && decode_digest(&r.hardware_profile_sha256) == Some(d.hardware_profile)
            && hash_bytes(&settings.profile) == d.profile
            && p.realm == d.realm
            && p.pool_id == d.pool
            && p.service_id == d.service
            && p.profile_sequence == d.profile_sequence
            && p.deployment_digest == digest
            && p.release_digest == d.release
            && checked(p.profile.digest())? == d.hardware_profile
            && decode_digest(&p.profile.reference_digest) == Some(d.reference),
        "inconsistent operator scope"
    );
    let approved_profile = profile::verified(
        &settings.identities,
        &settings.profile,
        d,
        &settings.profiles,
    )
    .await?;
    ensure!(
        approved_profile
            .selection
            .as_ref()
            .and_then(|s| s.service_caller.as_ref())
            == Some(&r.caller_type),
        "caller scope differs from approved release"
    );
    let slots = Slots::new(
        settings.asp.clone(),
        d.pool,
        d.service,
        d.realm.clone(),
        d.archive,
        d.device,
        digest,
    )?;
    let ledger = Ledger::open(settings.records.clone()).await?;
    sqlx::raw_sql("CREATE TABLE IF NOT EXISTS compute_v1_request(
        launcher BLOB NOT NULL, nonce BLOB NOT NULL, expires INTEGER NOT NULL,
        PRIMARY KEY(launcher,nonce));
        CREATE TABLE IF NOT EXISTS compute_v1_registration(
        revision INTEGER PRIMARY KEY AUTOINCREMENT, instance TEXT NOT NULL UNIQUE, state BLOB NOT NULL);
        CREATE TABLE IF NOT EXISTS compute_v1_receipt(
        id BLOB PRIMARY KEY, projection BLOB NOT NULL);")
        .execute(&settings.records).await?;
    let scope = Scope {
        realm: d.realm.clone(),
        audience: settings.profiles.provider_id().into(),
        identity: d.service.to_string(),
        role: "launcher".into(),
    };
    let s = Arc::new(Service {
        signer: key(&d.verifier)?,
        launcher: key(&d.launcher)?,
        slots,
        ledger,
        scope,
        settings,
        active: Mutex::new(None),
        appraisals: Semaphore::new(1),
    });
    // Fail before listening if the configured public key differs from the
    // one held by the Realm Signer.
    let _ = s
        .sign(&jcs(&json!(["actrium/verifier-boot/1", hex::encode(digest)])).into_bytes())
        .await?;
    Ok(Router::new()
        .route("/verifier/v1/compute/{op}", post(handle))
        .layer(DefaultBodyLimit::max(MAX_WIRE_BYTES - 1))
        .with_state(s))
}
async fn handle(
    State(s): State<Arc<Service>>,
    Path(op): Path<String>,
    body: Bytes,
) -> Result<Vec<u8>, StatusCode> {
    match tokio::time::timeout(Duration::from_secs(112), s.exchange(&op, &body)).await {
        Ok(Ok(v)) => Ok(v),
        Ok(Err(e)) => {
            // Emit only contexts selected here, never peer data, vendor
            // diagnostics, credentials, SQL parameters or proof material.
            tracing::warn!(reason=%e,"denied compute operation");
            Err(StatusCode::FORBIDDEN)
        }
        Err(_) => Err(StatusCode::GATEWAY_TIMEOUT),
    }
}
impl Service {
    fn deployment(&self) -> &Deployment {
        &self.settings.deployment
    }
    async fn sign(&self, bytes: &[u8]) -> Result<Vec<u8>> {
        let d = self.deployment();
        let signature = self
            .settings
            .profiles
            .sign_verifier_assurance(&d.realm, &d.verifier, bytes)
            .await
            .map_err(|_| anyhow::anyhow!("Signer unavailable"))?
            .context("Realm key changed")?;
        check_proof(&self.signer, bytes, &signature)
            .map_err(|_| anyhow::anyhow!("Signer reply invalid"))?;
        Ok(signature)
    }
    async fn exchange(&self, op: &str, body: &[u8]) -> Result<Vec<u8>> {
        let q = checked(Request::verify(
            body,
            &self.scope,
            op,
            &self.launcher,
            now_ms(),
        ))
        .context("request authentication")?;
        let d = self.deployment();
        // A committed request is never replayable, even across process restarts.
        sqlx::query("INSERT INTO compute_v1_request(launcher,nonce,expires) VALUES(?,?,?)")
            .bind(d.launcher.as_slice())
            .bind(q.nonce().as_slice())
            .bind(i64::try_from(q.expires_ms())?)
            .execute(&self.settings.records)
            .await
            .context("control replay or persistent state unavailable")?;
        let now = now_ms();
        ensure!(
            now < q.expires_ms()
                && (now < d.expires_ms
                    || matches!(
                        op,
                        "revoke" | "release" | "quarantine" | "invalidate" | "revoke-session"
                    )),
            "expired scope"
        );
        let payload = q.payload();
        let result = match op {
            "acquire" | "renew" | "status" | "revoke" | "release" | "quarantine" => {
                let observation = self
                    .slots
                    .handle(op, payload)
                    .await
                    .context("accelerator transition refused")?;
                let sig = self.sign(&observation.signing_input()?).await?;
                json!({"observation":observation,"signature":hex::encode(sig)})
            }
            "registration" => {
                self.register(
                    serde_json::from_value(payload.clone()).context("registration syntax")?,
                )
                .await?
            }
            "challenge" => {
                self.issue(serde_json::from_value(payload.clone()).context("challenge syntax")?)
                    .await?
            }
            "evidence" => {
                self.appraise(serde_json::from_value(payload.clone()).context("evidence syntax")?)
                    .await?
            }
            "current" | "ready" | "revoke-session" => {
                self.lookup(
                    op,
                    serde_json::from_value(payload.clone()).context("lookup syntax")?,
                )
                .await?
            }
            "invalidate" => {
                let end: End =
                    serde_json::from_value(payload.clone()).context("invalidation syntax")?;
                let mut table = self.active.lock().await;
                let a = table
                    .as_deref()
                    .filter(|a| a.launch.instance == end.instance)
                    .context("unknown launch")?;
                self.ledger
                    .invalidate(&a.seed, now_ms())
                    .await
                    .context("retirement failed")?;
                *table = None;
                json!({"ok":true})
            }
            _ => bail!("unsupported request"),
        };
        let response = checked(Response::new(
            &q,
            &self.signer,
            now_ms(),
            q.expires_ms(),
            result,
        ))?;
        let sig = self.sign(&response.sign_input()).await?;
        ensure!(now_ms() < q.expires_ms(), "expired request");
        checked(response.encode(&sig))
    }

    async fn identity(&self, launch: &Launch, credential: &[u8]) -> Result<LiveIdentity> {
        let d = self.deployment();
        let profile = profile::verified(
            &self.settings.identities,
            &self.settings.profile,
            d,
            &self.settings.profiles,
        )
        .await
        .context("live profile")?;
        let kid = AIdCredential::decode(credential)
            .context("credential format")?
            .key_id;
        let issuer = profile.issuer_key(kid).context("unrecognized issuer")?;
        let mut public = [0u8; 32];
        ensure!(
            STANDARD
                .decode_slice(&issuer.public_key, &mut public)
                .map_err(|_| anyhow::anyhow!("issuer key"))?
                == 32,
            "issuer size"
        );
        let issuer = key(&public)?;
        identity::authenticate(
            &self.settings.identities,
            credential,
            &Expected {
                profile: &profile,
                provider: self.settings.profiles.provider_id(),
                issuer: &issuer,
                actor_id: &launch.actor,
                archive_sha256: d.archive,
                manifest_sha256: d.manifest,
                allow_public_development: self.settings.allow_development_credentials,
            },
        )
        .await
        .context("registered managed identity")
    }
    async fn register(&self, request: Register) -> Result<Value> {
        let d = self.deployment();
        let l = request.launch;
        let digest = checked(l.digest(d))?;
        let credential = raw_hex(&request.credential)?;
        let live = self.identity(&l, &credential).await?;
        let mut table = self.active.lock().await;
        let owner = owner(d, &l);
        let lease = self
            .slots
            .current(&owner, l.generation)
            .await
            .context("live generation")?;
        let expiry = d
            .expires_ms
            .min(live.expires_at_ms)
            .min(lease.expires_at_ms);
        let (revision, state) = match &live.current_state {
            Some(s) => (s.revision, s.actr_state_digest.as_ref().try_into()?),
            None => {
                let state = hash_json(
                    "actrium/compute-registration/1",
                    json!([
                        &live.actor_id,
                        &live.principal_id,
                        hex::encode(live.public_key.as_bytes()),
                        live.development,
                        hex::encode(digest),
                        hex::encode(d.archive),
                        hex::encode(d.manifest),
                        hex::encode(d.profile),
                        hex::encode(d.inventory),
                    ]),
                );
                let id =
                    sqlx::query("INSERT INTO compute_v1_registration(instance,state) VALUES(?,?)")
                        .bind(l.instance.to_string())
                        .bind(state.as_slice())
                        .execute(&self.settings.records)
                        .await
                        .context("duplicate launch")?
                        .last_insert_rowid();
                (u64::try_from(id)?, state)
            }
        };
        let registration = Registration {
            principal: live.principal_id,
            actor_key: live.public_key.to_bytes(),
            state,
            revision,
            policy: self.settings.policy.digest(),
        };
        let seed = checked(challenge(expiry, None).context(d, &l, &registration))?;
        self.ledger
            .register(&seed, lease.expires_at_ms.min(d.expires_ms), now_ms())
            .await
            .context("launch registration declined")?;
        let value = json!(registration);
        *table = Some(Arc::new(Active {
            launch: l,
            registration,
            owner,
            credential: Mutex::new(credential),
            seed,
        }));
        Ok(value)
    }
    async fn active(&self, id: Uuid) -> Result<Arc<Active>> {
        self.active
            .lock()
            .await
            .clone()
            .filter(|a| a.launch.instance == id)
            .context("unregistered instance")
    }
    /// Sample the authorized assignment on each read. The SQL ledger protects
    /// against stale completions, even across an appraisal or Signer call.
    async fn check(&self, a: &Active, fresh: Option<&[u8]>) -> Result<(LiveIdentity, u64)> {
        let mut saved = a.credential.lock().await;
        let live = self.identity(&a.launch, fresh.unwrap_or(&saved)).await?;
        ensure!(
            live.public_key.as_bytes() == &a.registration.actor_key
                && live.principal_id == a.registration.principal
                && live
                    .current_state
                    .as_ref()
                    .is_none_or(|v| v == &a.seed.subject),
            "identity changed"
        );
        let slot = self
            .slots
            .current(&a.owner, a.launch.generation)
            .await
            .context("slot fenced")?;
        let expires = slot.expires_at_ms.min(self.deployment().expires_ms);
        self.ledger
            .heartbeat(&a.seed, expires, now_ms())
            .await
            .context("stale assignment")?;
        let until = expires.min(live.expires_at_ms);
        if let Some(raw) = fresh {
            *saved = raw.to_vec();
        }
        Ok((live, until))
    }
    fn caller(&self, ctx: &Transcript) -> [u8; 32] {
        hash_bytes(match ctx.purpose {
            Purpose::ServeSession => &self.deployment().peer,
            Purpose::RuntimeAdmission => &self.deployment().launcher,
        })
    }
    async fn issue(&self, request: Begin) -> Result<Value> {
        let a = self.active(request.instance).await?;
        let (_, expires) = self.check(&a, None).await?;
        let challenge = challenge(expires, request.peer_dh);
        let ctx = checked(challenge.context(self.deployment(), &a.launch, &a.registration))?;
        self.ledger
            .issue(&ctx, self.caller(&ctx), now_ms())
            .await
            .context("challenge refused")?;
        let signature = self
            .sign(&checked(challenge_input(&ctx, now_ms()))?)
            .await?;
        Ok(json!({"challenge":challenge,"signature":hex::encode(signature)}))
    }
    async fn lookup(&self, op: &str, q: Lookup) -> Result<Value> {
        let a = self.active(q.instance).await?;
        ensure!(q.id == q.challenge.id, "result identifier");
        let ctx = checked(
            q.challenge
                .context(self.deployment(), &a.launch, &a.registration),
        )?;
        if op == "revoke-session" {
            self.ledger
                .revoke_session(&ctx, q.id, now_ms())
                .await
                .context("revocation refused")?;
            return Ok(json!({"ok":true}));
        }
        let (_, until) = self.check(&a, None).await?;
        let current = self
            .ledger
            .current(&ctx, now_ms())
            .await
            .context("inactive result")?;
        ensure!(
            q.id == current.id && current.deadline_ms <= until,
            "grant superseded"
        );
        if op == "ready" {
            self.ledger
                .mark_ready(&ctx, q.id, now_ms())
                .await
                .context("readiness refused")?;
            return Ok(json!({"ok":true}));
        }
        Ok(json!(current))
    }
    async fn appraise(&self, q: Evidence) -> Result<Value> {
        let _single = self.appraisals.try_acquire().context("appraisal busy")?;
        let d = self.deployment();
        let a = self.active(q.instance).await?;
        let ctx = checked(q.challenge.context(d, &a.launch, &a.registration))?;
        let challenge = checked(verify_challenge(
            &ctx,
            jcs(&json!(checked(ctx.fields())?)).as_bytes(),
            &self.signer,
            &raw_hex(&q.challenge_signature)?,
            now_ms(),
        ))?;
        let pending = self
            .ledger
            .consume(&ctx, self.caller(&ctx), now_ms())
            .await
            .context("stale or replayed challenge")?;
        let credential = raw_hex(&q.credential)?;
        let (live, _) = self.check(&a, Some(&credential)).await?;
        live.verify_possession(&challenge, &raw_hex(&q.actor_signature)?)
            .context("managed Actr proof")?;
        let guest_input = jcs(&json!([
            "actrium/guest-proof/2",
            a.launch.instance,
            hex::encode(challenge.binding().context),
            hex::encode(a.launch.guest_sign),
            hex::encode(a.launch.guest_dh),
            ctx.purpose.as_str(),
            hex::encode(d.model)
        ]));
        check_proof(
            &key(&a.launch.guest_sign)?,
            guest_input.as_bytes(),
            &raw_hex(&q.guest_signature)?,
        )
        .map_err(|_| anyhow::anyhow!("Guest possession"))?;
        match (q.challenge.peer_dh, q.peer_signature) {
            (Some(agreement_key), Some(proof)) => checked(challenge.verify(
                Possession::Peer { agreement_key },
                &key(&d.peer)?,
                &raw_hex(&proof)?,
                now_ms(),
            ))?,
            (None, None) => {}
            _ => bail!("wrong peer scope"),
        }
        let frame = STANDARD.decode(&q.frame).context("frame encoding")?;
        ensure!(STANDARD.encode(&frame) == q.frame, "noncanonical evidence");
        let evidence_digest = hash_bytes(&frame);
        checked(challenge.verify(
            Possession::Launcher { evidence_digest },
            &self.launcher,
            &raw_hex(&q.launcher_signature)?,
            now_ms(),
        ))?;
        let release = self.settings.release.verify(
            &self.settings.operator,
            d.pool,
            self.settings.profiles.provider_id(),
            now_ms(),
        )?;
        let evaluated = self
            .settings
            .policy
            .evaluate(
                Some(self.settings.provider.as_ref()),
                &release,
                &ctx,
                &frame,
                evidence_digest,
            )
            .await?;
        ensure!(evaluated.permission == Permission::Allow, "not authorized");
        let (_, live_until) = self.check(&a, None).await?;
        self.ledger
            .recheck(&pending, &ctx, now_ms())
            .await
            .context("stale approval")?;
        let mut until = live_until.min(evaluated.expires_ms);
        if let Some(parent) = pending.admission {
            let runtime = self
                .ledger
                .current(&a.seed, now_ms())
                .await
                .context("missing admission")?;
            ensure!(parent == runtime.id, "admission superseded");
            until = until.min(runtime.deadline_ms);
        }
        let assessment = Assessment {
            permission: evaluated.permission,
            policy_version: POLICY_VERSION.into(),
            tcb: evaluated.facts.tcb,
            advisories: evaluated.facts.advisories.clone(),
            warnings: evaluated.warnings.clone(),
            coverage: evaluated.facts.coverage,
            profile_digest: evaluated.facts.profile_digest,
            findings_digest: evaluated.findings_digest,
            previous: pending.previous,
            admission: pending.admission,
        };
        let claims = ResultClaims {
            id: q.challenge.id,
            revocation_generation: a.launch.generation,
            issued_at_ms: now_ms(),
            not_after_ms: until,
            evidence_digest,
            assessment_digest: checked(assessment.digest())?,
        };
        let signature = hex::encode(self.sign(&checked(claims.signing_input(&ctx))?).await?);
        let projection = projection(d, &a, &ctx, &q.challenge, &claims, &assessment, &evaluated)?;
        let ticket_sig = hex::encode(self.sign(jcs(&projection).as_bytes()).await?);
        let ticket = json!({"claims":projection,"signature":ticket_sig});
        let (_, current_limit) = self.check(&a, None).await?;
        ensure!(current_limit >= until, "authority shortened");
        self.ledger
            .commit(pending, &ctx, &claims, now_ms())
            .await
            .context("grant publication refused")?;
        let current = self
            .ledger
            .current(&ctx, now_ms())
            .await
            .context("invalid published grant")?;
        let grant = Grant {
            challenge: q.challenge,
            claims,
            assessment,
            current,
            signature,
            ticket,
        };
        checked(
            grant
                .receipt(&checked(grant.signature_bytes())?)
                .verify_default(&ctx, &current, d.hardware_profile, &self.signer, now_ms()),
        )?;
        let value = json!(grant);
        // Keep signed projections for independent audit, never raw evidence,
        // credential bytes, identifiers from device certificates or private keys.
        let audit = json!({"context":checked(ctx.fields())?,"grant":value});
        sqlx::query("INSERT INTO compute_v1_receipt(id,projection) VALUES(?,?)")
            .bind(claims.id.as_slice())
            .bind(jcs(&audit).into_bytes())
            .execute(&self.settings.records)
            .await
            .context("audit persistence failed")?;
        Ok(value)
    }
}

fn projection(
    d: &Deployment,
    a: &Active,
    ctx: &Transcript,
    c: &Challenge,
    claims: &ResultClaims,
    assessment: &Assessment,
    e: &Evaluation,
) -> Result<Value> {
    let fields = checked(ctx.fields())?;
    let binding = checked(actr_protocol::verifier::compute::Binding::parse(&fields))?;
    let id = hex::encode(claims.id);
    let f = &e.facts;
    let mut value = json!({
        "domain":TICKET_DOMAIN,"id":id,"lease":id,"context":hex::encode(binding.context),
        "instance":a.launch.instance,"epoch":a.launch.generation,
        "purpose":ctx.purpose.as_str(),"audience":ctx.audience,"subject":a.launch.actor,
        "principal":a.registration.principal,"state":hex::encode(a.registration.state),
        "policy":hex::encode(a.registration.policy),"deployment":hex::encode(a.launch.deployment),
        "launch":hex::encode(ctx.launch_digest),"reference":hex::encode(d.reference),
        "model_digest":hex::encode(d.model),"profile":hex::encode(d.profile),
        "archive_digest":hex::encode(d.archive),"recipient":hex::encode(ctx.recipient_key_digest),
        "channel":hex::encode(ctx.channel_digest),"scope":hex::encode(ctx.scope_digest()),
        "guest_sign":hex::encode(a.launch.guest_sign),"guest_dh":hex::encode(a.launch.guest_dh),
        "client_sign":hex::encode(d.peer),"client_dh":c.peer_dh.map(hex::encode)
    });
    let findings = json!({
        "evidence":hex::encode(claims.evidence_digest),"issued":claims.issued_at_ms,"expires":claims.not_after_ms,
        "admission":assessment.admission.map(hex::encode),"previous":assessment.previous.map(hex::encode),
        "decision":assessment.permission,"policy_version":assessment.policy_version,"model_visibility":"public","private_release":false,
        "attachment":f.coverage.attachment,"gpu":"success","tcb":f.tcb.as_str(),"events":f.boot_events,
        "advisories":f.advisories,"warnings":e.warnings,"gpu_expiry_exception":f.accelerator_collateral_expires_ms.is_none(),
        "findings":hex::encode(e.findings_digest),"cpu_collateral_expires":f.cpu_collateral_expires_ms,
        "gpu_collateral_expires":f.accelerator_collateral_expires_ms,"gpu_ocsp_verified":f.accelerator_revocation_checked
    });
    value
        .as_object_mut()
        .unwrap()
        .extend(findings.as_object().unwrap().clone());
    Ok(value)
}
