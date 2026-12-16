//! Authoritative GPU assignments, independent of the Service placement reservation.
//! The caller authenticates the agent and supplies server time in Unix milliseconds.
//! All mutations and admission reads take the same immediate ASP transaction.

use super::{
    Action, Capacity, Phase, PlacementUnavailable, Store, load_operation, load_service_at,
};
use crate::protocol::{
    Backend,
    accelerator::{Lease, MAX_LEASE_MS, Owner},
};
use anyhow::{Context, Result, ensure};
use rusqlite::{OptionalExtension, Transaction, params};
use uuid::Uuid;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum State {
    Active,
    Fenced,
    Quarantined,
    Released,
}

struct Record {
    lease: Lease,
    state: State,
    observed_ms: u64,
    initial_ttl_ms: u64,
}

enum Lookup {
    Status,
    Acquire(Owner),
    Token(Lease),
}

fn deadline(at_ms: u64, ttl_ms: u64) -> Result<u64> {
    ensure!(
        at_ms > 0 && (1..=MAX_LEASE_MS).contains(&ttl_ms),
        "invalid accelerator lease period"
    );
    at_ms
        .checked_add(ttl_ms)
        .filter(|end| i64::try_from(*end).is_ok())
        .context("accelerator lease deadline overflow")
}

/// A claimed Start can acquire during cold start. A successful Start keeps its
/// assignment while the Service is running, after ASP clears the task payload.
fn assigned(tx: &Transaction<'_>, owner: &Owner, at_ms: u64) -> Result<bool> {
    let service = load_service_at(tx, owner.service_id, at_ms / 1000)?;
    let operation = load_operation(tx, owner.operation_id)?;
    let Some(deployment) = &service.deployment else {
        return Ok(false);
    };
    let (enabled, capacity): (bool, String) = tx.query_row(
        "SELECT enabled, capacity FROM pools WHERE id=?1",
        [owner.pool_id.to_string()],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?;
    let capacity: Capacity = serde_json::from_str(&capacity)?;
    Ok(enabled
        && capacity.backend == Backend::Vm
        && capacity.profiles.contains(&service.package.profile)
        && service.id == owner.service_id
        && service.pool_id == Some(owner.pool_id)
        && service.revision == owner.revision
        && service.package.profile == "actr.container/1"
        && deployment.package.profile == service.package.profile
        && service.package.service.sha256 == hex::encode(owner.release_digest)
        && deployment.package.service.sha256 == service.package.service.sha256
        && operation.id == owner.operation_id
        && operation.service_id == service.id
        && operation.revision == service.revision
        && operation.claimed
        && !operation.needs_realm
        && !operation.cancel_deployment
        && matches!(operation.action, Action::Start | Action::Restart)
        && matches!(
            (operation.phase, service.state.as_str()),
            (Phase::Running, "pending") | (Phase::Succeeded, "running")
        ))
}

/// Keep retired rows so an old operation or instance can never allocate again.
/// The database-wide sequence is monotonic across pools, releases and restarts.
fn latest(
    tx: &Transaction<'_>,
    pool: Uuid,
    slot: u32,
    at_ms: u64,
    lookup: Lookup,
) -> Result<Option<Record>> {
    ensure!(
        !pool.is_nil() && slot == 0 && at_ms != 0,
        "invalid accelerator lookup"
    );
    tx.execute_batch(
        "CREATE TABLE IF NOT EXISTS accelerator_leases (
            generation INTEGER PRIMARY KEY AUTOINCREMENT,
            pool_id TEXT NOT NULL REFERENCES pools(id),
            slot INTEGER NOT NULL CHECK(slot=0),
            operation_id TEXT NOT NULL UNIQUE REFERENCES operations(id),
            instance_id TEXT NOT NULL UNIQUE,
            owner TEXT NOT NULL,
            initial_ttl_ms INTEGER NOT NULL,
            issued_ms INTEGER NOT NULL,
            expires_ms INTEGER NOT NULL,
            observed_ms INTEGER NOT NULL,
            state TEXT NOT NULL CHECK(state IN ('active','fenced','quarantined','released'))
        );
        CREATE INDEX IF NOT EXISTS accelerator_history
          ON accelerator_leases(pool_id,slot,generation DESC);
        CREATE UNIQUE INDEX IF NOT EXISTS accelerator_exclusive
          ON accelerator_leases(pool_id,slot) WHERE state != 'released';
        CREATE UNIQUE INDEX IF NOT EXISTS accelerator_service
          ON accelerator_leases(json_extract(owner,'$.service_id')) WHERE state != 'released';",
    )?;
    let row = tx
        .query_row(
            "SELECT owner,generation,issued_ms,expires_ms,state,observed_ms,initial_ttl_ms
             FROM accelerator_leases WHERE pool_id=?1 AND slot=?2 ORDER BY generation DESC LIMIT 1",
            params![pool.to_string(), slot],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get::<_, String>(4)?,
                    row.get(5)?,
                    row.get(6)?,
                ))
            },
        )
        .optional()?;
    let Some((raw, generation, issued_at_ms, expires_at_ms, state, observed_ms, initial_ttl_ms)) =
        row
    else {
        return Ok(None);
    };
    let lease = Lease {
        owner: serde_json::from_str(&raw)?,
        generation,
        issued_at_ms,
        expires_at_ms,
    };
    lease.validate()?;
    ensure!(
        lease.owner.pool_id == pool && lease.owner.slot == slot && observed_ms >= issued_at_ms,
        "inconsistent accelerator record"
    );
    // Delayed calls about a retired token must never advance or roll back the
    // clock of a newer token. Compare the full lease before changing any state.
    if matches!(lookup, Lookup::Token(token) if token != lease) {
        return Ok(None);
    }
    let mut state = match state.as_str() {
        "active" => State::Active,
        "fenced" => State::Fenced,
        "quarantined" => State::Quarantined,
        "released" => State::Released,
        _ => anyhow::bail!("unknown accelerator state"),
    };
    // A denial caused by expiry or clock regression must survive the caller's
    // failed renewal. Commit the fence before converting a denial into an error.
    let competing = matches!(lookup, Lookup::Acquire(owner) if owner != lease.owner);
    if state == State::Active && !(competing && at_ms < observed_ms) {
        if at_ms < observed_ms || at_ms >= expires_at_ms || !assigned(tx, &lease.owner, at_ms)? {
            state = State::Fenced;
            transition(tx, generation, State::Fenced, at_ms)?;
        } else if at_ms > observed_ms {
            tx.execute(
                "UPDATE accelerator_leases SET observed_ms=?2 WHERE generation=?1",
                params![generation, at_ms],
            )?;
        }
    }
    Ok(Some(Record {
        lease,
        state,
        observed_ms,
        initial_ttl_ms,
    }))
}

fn matching(tx: &Transaction<'_>, lease: Lease, at_ms: u64) -> Result<Option<Record>> {
    latest(
        tx,
        lease.owner.pool_id,
        lease.owner.slot,
        at_ms,
        Lookup::Token(lease),
    )
}

fn transition(tx: &Transaction<'_>, generation: u64, state: State, at_ms: u64) -> Result<()> {
    let target = match state {
        State::Active => anyhow::bail!("fenced slots cannot be reactivated"),
        State::Fenced => "fenced",
        State::Quarantined => "quarantined",
        State::Released => "released",
    };
    ensure!(
        tx.execute(
            "UPDATE accelerator_leases SET state=?2,observed_ms=max(observed_ms,?3)
             WHERE generation=?1",
            params![generation, target, at_ms]
        )? == 1,
        "missing accelerator generation"
    );
    Ok(())
}

/// Retry only the exact original request. Reacquisition after cleanup needs a
/// new ASP operation and a fresh runtime instance, even for the same release.
pub fn acquire(store: &Store, owner: Owner, at_ms: u64, ttl_ms: u64) -> Result<Lease> {
    owner.validate()?;
    let expires_at_ms = deadline(at_ms, ttl_ms)?;
    let lease = store.placement_tx(|tx| {
        if let Some(prior) = latest(tx, owner.pool_id, owner.slot, at_ms, Lookup::Acquire(owner))? {
            if prior.state != State::Released {
                let retry = prior.state == State::Active
                    && prior.lease.owner == owner
                    && ttl_ms == prior.initial_ttl_ms;
                return Ok(retry.then_some(prior.lease));
            }
            if at_ms < prior.observed_ms {
                return Ok(None);
            }
        }
        ensure!(
            assigned(tx, &owner, at_ms)?,
            "no active ASP assignment for this accelerator"
        );
        let inserted = tx.execute(
            "INSERT INTO accelerator_leases
             (pool_id,slot,operation_id,instance_id,owner,initial_ttl_ms,
              issued_ms,expires_ms,observed_ms,state)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?7,'active') ON CONFLICT DO NOTHING",
            params![
                owner.pool_id.to_string(),
                owner.slot,
                owner.operation_id.to_string(),
                owner.instance_id.to_string(),
                serde_json::to_string(&owner)?,
                ttl_ms,
                at_ms,
                expires_at_ms,
            ],
        )?;
        if inserted == 0 {
            return Ok(None);
        }
        Ok(Some(Lease {
            owner,
            generation: tx.last_insert_rowid().try_into()?,
            issued_at_ms: at_ms,
            expires_at_ms,
        }))
    })?;
    lease.ok_or_else(|| {
        PlacementUnavailable("accelerator slot unavailable or stale assignment".into()).into()
    })
}

/// The supplied lease is a compare-and-swap token including the old deadline.
pub fn renew(store: &Store, lease: Lease, at_ms: u64, ttl_ms: u64) -> Result<Lease> {
    lease.validate()?;
    let expires_at_ms = deadline(at_ms, ttl_ms)?;
    store
        .placement_tx(|tx| {
            let Some(prior) = matching(tx, lease, at_ms)? else {
                return Ok(None);
            };
            if prior.state != State::Active
                || at_ms <= lease.issued_at_ms
                || expires_at_ms <= lease.expires_at_ms
            {
                return Ok(None);
            }
            tx.execute(
                "UPDATE accelerator_leases SET issued_ms=?2,expires_ms=?3 WHERE generation=?1",
                params![lease.generation, at_ms, expires_at_ms],
            )?;
            Ok(Some(Lease {
                issued_at_ms: at_ms,
                expires_at_ms,
                ..lease
            }))
        })?
        .context("accelerator lease no longer renewable")
}

/// Only an exact match to an active token is eligible for authorization.
pub fn current(store: &Store, lease: Lease, at_ms: u64) -> Result<bool> {
    lease.validate()?;
    store.placement_tx(|tx| {
        Ok(matching(tx, lease, at_ms)?.is_some_and(|r| r.state == State::Active))
    })
}

pub fn status(store: &Store, pool: Uuid, slot: u32, at_ms: u64) -> Result<Option<(Lease, State)>> {
    store.placement_tx(|tx| {
        Ok(latest(tx, pool, slot, at_ms, Lookup::Status)?.map(|r| (r.lease, r.state)))
    })
}

/// Fencing alone never returns the device to the pool.
pub fn revoke(store: &Store, lease: Lease, at_ms: u64) -> Result<()> {
    lease.validate()?;
    let matched = store.placement_tx(|tx| {
        let Some(row) = matching(tx, lease, at_ms)? else {
            return Ok(false);
        };
        if row.state == State::Active {
            transition(tx, lease.generation, State::Fenced, at_ms)?;
        }
        Ok(true)
    })?;
    ensure!(matched, "stale accelerator revocation");
    Ok(())
}

/// Only an authenticated cleanup authority may report an observed clean device.
/// A failed or ambiguous cleanup enters durable quarantine immediately.
pub fn cleanup(store: &Store, lease: Lease, at_ms: u64, clean: bool) -> Result<()> {
    lease.validate()?;
    let matched = store.placement_tx(|tx| {
        let Some(row) = matching(tx, lease, at_ms)? else {
            return Ok(false);
        };
        let state = match (row.state, clean) {
            (State::Released, _) => return Ok(clean),
            (State::Active, true) => return Ok(false),
            (_, false) => State::Quarantined,
            (_, true) if at_ms < row.observed_ms => return Ok(false),
            (State::Quarantined, true) if at_ms == row.observed_ms => return Ok(false),
            (_, true) => State::Released,
        };
        transition(tx, lease.generation, state, at_ms)?;
        Ok(true)
    })?;
    ensure!(
        matched,
        "accelerator cleanup requires the current fenced assignment"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::{Artifact, Deployment, Package, Report, Resources};
    use std::sync::{Arc, Barrier};

    const AT: u64 = 1_000;
    const TTL: u64 = 500;

    fn fixture() -> Result<(tempfile::TempDir, Store, Owner)> {
        let dir = tempfile::tempdir()?;
        let store = Store::open(&dir.path().join("asp.db"))?;
        let pool_id = Uuid::new_v4();
        let profile = "actr.container/1";
        let resources = Resources::for_profile(profile);
        let capacity = Capacity {
            backend: Backend::Vm,
            architecture: "x86_64".into(),
            cpu_millis: resources.cpu_millis,
            memory_bytes: resources.memory_bytes,
            storage_bytes: resources.storage_bytes,
            profiles: vec![profile.into()],
            storage_class: None,
            kubernetes: None,
        };
        store.tx(|tx| {
            tx.execute(
                "INSERT INTO pools VALUES (?1,'VM','certificate',1,?2,?3)",
                params![
                    pool_id.to_string(),
                    serde_json::to_string(&capacity)?,
                    super::super::now()
                ],
            )?;
            Ok(())
        })?;
        let artifact = Artifact {
            sha256: "ab".repeat(32),
            actor_type: "example.org/service@1.0.0".into(),
            public_key: "fixture".into(),
            key_id: "public".into(),
        };
        let package = Package {
            name: "public".into(),
            profile: profile.into(),
            front: Some(Artifact {
                actor_type: "example.org/front@1.0.0".into(),
                ..artifact.clone()
            }),
            service: artifact,
            publisher_id: None,
        };
        let service = store.prepare(
            package.clone(),
            "public".into(),
            pool_id,
            resources,
            "prepare",
            "public",
        )?;
        let reservation = store.reserve(service.id, pool_id)?;
        let operation = store.initialize(
            service.id,
            reservation.lease_id.unwrap(),
            "init",
            "test.example",
            false,
        )?;
        let deployment = Deployment {
            package,
            realm: store.service(service.id)?.realm.unwrap(),
            issuer: String::new(),
            signaling: String::new(),
            ice_urls: vec![],
            service_href: String::new(),
            dependencies: Default::default(),
            public_https: Default::default(),
            http_terminals: Default::default(),
            workload_config: Default::default(),
            generate_peer_acl: false,
            open_join: false,
            profile_sequence: 1,
            realm_profile: None,
            cpu_millis: resources.cpu_millis,
            memory_bytes: resources.memory_bytes,
            storage_bytes: resources.storage_bytes,
        };
        let owner = Owner {
            pool_id,
            slot: 0,
            service_id: service.id,
            operation_id: operation.id,
            instance_id: Uuid::new_v4(),
            revision: operation.revision,
            release_digest: [0xab; 32],
        };
        store.provisioned(operation, deployment, None)?;
        assert!(acquire(&store, owner, AT, TTL).is_err(), "unclaimed task");
        let task = store
            .poll(pool_id, "certificate", &capacity, &[], &[], false)?
            .unwrap();
        assert_eq!(task.operation_id, owner.operation_id);
        Ok((dir, store, owner))
    }

    fn finish(store: &Store, owner: Owner, phase: Phase) -> Result<()> {
        let report = Report {
            operation_id: owner.operation_id,
            service_id: owner.service_id,
            revision: owner.revision,
            phase,
            actr_id: (phase == Phase::Succeeded).then(|| {
                format!(
                    "a1.{}",
                    store.service(owner.service_id).unwrap().realm.unwrap()
                )
            }),
            detail: String::new(),
        };
        store.tx(|tx| super::super::apply_report(tx, owner.pool_id, &report))
    }

    fn restart(store: &Store, prior: Owner) -> Result<Owner> {
        let operation = store.action(prior.service_id, Action::Restart, "restart")?;
        let capacity = store.pools()?.remove(0).capacity;
        let task = store
            .poll(prior.pool_id, "certificate", &capacity, &[], &[], false)?
            .unwrap();
        assert_eq!(task.operation_id, operation.id);
        Ok(Owner {
            operation_id: operation.id,
            revision: operation.revision,
            instance_id: Uuid::new_v4(),
            ..prior
        })
    }

    #[test]
    fn enrollment_identity_and_release_are_checked_under_the_write_lock() -> Result<()> {
        let (_dir, store, a) = fixture()?;
        for wrong in [
            Owner {
                pool_id: Uuid::new_v4(),
                ..a
            },
            Owner { slot: 1, ..a },
            Owner {
                service_id: Uuid::new_v4(),
                ..a
            },
            Owner {
                operation_id: Uuid::new_v4(),
                ..a
            },
            Owner {
                instance_id: Uuid::nil(),
                ..a
            },
            Owner {
                revision: a.revision + 1,
                ..a
            },
            Owner {
                release_digest: [0x17; 32],
                ..a
            },
        ] {
            assert!(acquire(&store, wrong, AT, TTL).is_err());
        }
        for (at, ttl) in [
            (0, TTL),
            (AT, 0),
            (AT, MAX_LEASE_MS + 1),
            (i64::MAX as u64, TTL),
            (u64::MAX, TTL),
        ] {
            assert!(acquire(&store, a, at, ttl).is_err());
        }
        assert!(status(&store, a.pool_id, 0, AT)?.is_none());
        let lease = acquire(&store, a, AT, TTL)?;
        assert_eq!(acquire(&store, a, AT + 1, TTL)?, lease);
        assert!(acquire(&store, a, AT + 2, TTL + 1).is_err());
        let other = Owner {
            instance_id: Uuid::new_v4(),
            ..a
        };
        assert!(acquire(&store, other, AT + 3, TTL).is_err());
        for bad in [
            Lease {
                owner: other,
                ..lease
            },
            Lease {
                generation: lease.generation + 1,
                ..lease
            },
        ] {
            assert!(!current(&store, bad, AT + 4)?);
            assert!(renew(&store, bad, AT + 4, TTL).is_err());
            assert!(revoke(&store, bad, AT + 4).is_err());
            assert!(cleanup(&store, bad, AT + 4, false).is_err());
        }
        let renewed = renew(&store, lease, AT + 5, TTL)?;
        assert_eq!(renewed.generation, lease.generation);
        assert_eq!(renewed.expires_at_ms, AT + 5 + TTL);
        assert!(!current(&store, lease, AT + 6)?);
        assert!(renew(&store, lease, AT + 6, TTL).is_err());
        assert_eq!(acquire(&store, a, AT + 7, TTL)?, renewed);
        finish(&store, a, Phase::Succeeded)?;
        let live = renew(&store, renewed, AT + 8, TTL)?;
        assert!(current(&store, live, AT + 9)?);
        store.action(a.service_id, Action::Stop, "stop")?;
        assert!(renew(&store, live, AT + 10, TTL).is_err());
        assert_eq!(
            status(&store, a.pool_id, 0, AT + 11)?,
            Some((live, State::Fenced))
        );
        Ok(())
    }

    #[test]
    fn expiry_survives_a_denied_renewal_restart_and_clock_rollback() -> Result<()> {
        let (dir, store, a) = fixture()?;
        let lease = acquire(&store, a, AT, TTL)?;
        finish(&store, a, Phase::Succeeded)?;
        let end = lease.expires_at_ms;
        assert!(current(&store, lease, end - 1)?);
        assert!(renew(&store, lease, end, TTL).is_err());
        drop(store);
        let store = Store::open(&dir.path().join("asp.db"))?;
        assert_eq!(
            status(&store, a.pool_id, 0, AT + 1)?,
            Some((lease, State::Fenced))
        );
        assert!(!current(&store, lease, end - 1)?);
        assert!(cleanup(&store, lease, end - 1, true).is_err());
        let b = restart(&store, a)?;
        assert!(acquire(&store, b, end + 1, TTL).is_err());
        cleanup(&store, lease, end + 2, true)?;
        assert!(
            acquire(
                &store,
                Owner {
                    instance_id: a.instance_id,
                    ..b
                },
                end + 3,
                TTL
            )
            .is_err()
        );
        let fresh = acquire(&store, b, end + 4, TTL)?;
        assert!(fresh.generation > lease.generation);
        assert!(acquire(&store, a, AT, TTL).is_err());
        assert!(!current(&store, lease, AT)?);
        assert!(revoke(&store, lease, AT).is_err());
        assert!(cleanup(&store, lease, AT, false).is_err());
        assert!(revoke(&store, lease, end + 5).is_err());
        assert!(cleanup(&store, lease, end + 5, true).is_err());
        assert!(current(&store, fresh, end + 5)?);
        Ok(())
    }

    #[test]
    fn uncertain_cleanup_holds_the_slot_until_reconciliation() -> Result<()> {
        let (dir, store, a) = fixture()?;
        let lease = acquire(&store, a, AT, TTL)?;
        assert!(cleanup(&store, lease, AT + 1, true).is_err());
        revoke(&store, lease, AT + 2)?;
        revoke(&store, lease, AT + 2)?;
        cleanup(&store, lease, AT + 3, false)?;
        assert!(cleanup(&store, lease, AT + 3, true).is_err());
        assert!(renew(&store, lease, AT + 4, TTL).is_err());
        drop(store);
        let store = Store::open(&dir.path().join("asp.db"))?;
        assert_eq!(
            status(&store, a.pool_id, 0, AT + 5)?,
            Some((lease, State::Quarantined))
        );
        assert!(acquire(&store, a, AT + 6, TTL).is_err());
        cleanup(&store, lease, AT + 7, true)?;
        cleanup(&store, lease, AT + 7, true)?;
        assert_eq!(
            status(&store, a.pool_id, 0, AT + 8)?,
            Some((lease, State::Released))
        );
        assert!(acquire(&store, a, AT + 9, TTL).is_err());
        assert!(
            acquire(
                &store,
                Owner {
                    instance_id: Uuid::new_v4(),
                    ..a
                },
                AT + 10,
                TTL
            )
            .is_err()
        );
        Ok(())
    }

    #[test]
    fn invalidated_assignment_never_becomes_current_again() -> Result<()> {
        for cause in ["failed", "release", "disabled", "clock"] {
            let (_dir, store, a) = fixture()?;
            let lease = acquire(&store, a, AT, TTL)?;
            assert!(current(&store, lease, AT + 20)?);
            match cause {
                "failed" => finish(&store, a, Phase::Failed)?,
                "release" => store.tx(|tx| {
                    let mut s = super::super::load_service(tx, a.service_id)?;
                    s.deployment.as_mut().unwrap().package.service.sha256 = "8c".repeat(32);
                    super::super::save_service(tx, &s)
                })?,
                "disabled" => store.enable_pool(a.pool_id, false)?,
                _ => assert!(!current(&store, lease, AT + 19)?),
            }
            assert!(!current(&store, lease, AT + 21)?, "{cause}");
            store.enable_pool(a.pool_id, true)?;
            assert!(renew(&store, lease, AT + 22, TTL).is_err());
        }
        Ok(())
    }

    #[test]
    fn two_connections_cannot_grant_the_same_slot_to_different_instances() -> Result<()> {
        let (dir, first, a) = fixture()?;
        let second = Store::open(&dir.path().join("asp.db"))?;
        let b = Owner {
            instance_id: Uuid::new_v4(),
            ..a
        };
        let start = Arc::new(Barrier::new(2));
        let results = [(first, a), (second, b)]
            .map(|(store, owner)| {
                let start = start.clone();
                std::thread::spawn(move || {
                    start.wait();
                    acquire(&store, owner, AT, TTL)
                })
            })
            .map(|t| t.join().unwrap());
        let mut granted = 0;
        for r in results {
            match r {
                Ok(_) => granted += 1,
                Err(e) => assert!(e.is::<PlacementUnavailable>(), "{e:?}"),
            }
        }
        assert_eq!(granted, 1);
        Ok(())
    }

    #[test]
    fn one_renewal_wins_and_a_delayed_retry_cannot_fence_it() -> Result<()> {
        let (dir, first, a) = fixture()?;
        let lease = acquire(&first, a, AT, TTL)?;
        let second = Store::open(&dir.path().join("asp.db"))?;
        let start = Arc::new(Barrier::new(2));
        let results = [(first, AT + 10), (second, AT + 20)]
            .map(|(store, at)| {
                let start = start.clone();
                std::thread::spawn(move || {
                    start.wait();
                    renew(&store, lease, at, TTL)
                })
            })
            .map(|t| t.join().unwrap());
        let winners: Vec<_> = results.into_iter().filter_map(Result::ok).collect();
        assert_eq!(winners.len(), 1);
        let store = Store::open(&dir.path().join("asp.db"))?;
        assert!(renew(&store, lease, AT + 1, TTL).is_err());
        assert!(current(&store, winners[0], AT + 21)?);
        Ok(())
    }
}
