//! Retain the independently authenticated manifest commitment with its
//! placement. Never substitute an absent package in the download catalog.
use super::{NewService, Service, Store, load_service, remember, request};
use actr_protocol::verifier::{decode_digest, now_ms};
use anyhow::{Context, Result, ensure};
use asp_protocol::local::SignedRelease;
use ed25519_dalek::VerifyingKey;
use rusqlite::{OptionalExtension, params};

pub(crate) struct LocalSelection {
    pub manifest: [u8; 32],
    pub caller: String,
}

impl Store {
    /// Called by the authenticated local preparation route after checking
    /// publisher signatures, exact metadata, resource limits and hardware policy.
    pub(crate) fn prepare_local(
        &self,
        approval: &SignedRelease,
        operator: &VerifyingKey,
    ) -> Result<Service> {
        let r = &approval.release;
        let fingerprint = hex::encode(r.digest()?);
        let key = format!("local-release:{fingerprint}");
        let raw = serde_json::to_vec(approval)?;
        self.placement_tx(|tx| {
            approval.verify(operator, r.pool_id, &r.audience, now_ms())?;
            tx.execute_batch(
                "CREATE TABLE IF NOT EXISTS local_releases (
                service_id TEXT PRIMARY KEY REFERENCES services(id),
                operator BLOB NOT NULL, approval BLOB NOT NULL
            );",
            )?;
            let service = match request(tx, &key, &fingerprint)? {
                Some(id) => load_service(tx, id.parse()?)?,
                None => {
                    let service = self.configured_service_with_id(
                        tx,
                        r.package.name.clone(),
                        NewService {
                            package: r.package.clone(),
                            pool: r.pool_id,
                            resources: r.resources,
                            configuration: Default::default(),
                        },
                        r.service_id,
                    )?;
                    super::save_service(tx, &service)?;
                    remember(tx, &key, &fingerprint, service.id)?;
                    service
                }
            };
            ensure!(
                service.id == r.service_id
                    && service.pool_id == Some(r.pool_id)
                    && service.state != "deleted"
                    && service.resources() == r.resources
                    && serde_json::to_value(&service.package)? == serde_json::to_value(&r.package)?,
                "local release no longer matches its placement"
            );
            let id = service.id.to_string();
            tx.execute(
                "INSERT OR IGNORE INTO local_releases(service_id,operator,approval)
                VALUES (?1,?2,?3)",
                params![id, operator.as_bytes(), raw],
            )?;
            let same: bool = tx.query_row(
                "SELECT operator=?2 AND approval=?3 FROM local_releases WHERE service_id=?1",
                params![id, operator.as_bytes(), raw],
                |row| row.get(0),
            )?;
            ensure!(same, "conflicting local release or operator");
            Ok(service)
        })
    }

    pub(crate) fn local_selection(
        &self,
        service: &Service,
        audience: &str,
    ) -> Result<Option<LocalSelection>> {
        self.tx(|tx| Self::verified_local_selection(tx, service, audience))
    }

    pub(super) fn verified_local_selection(
        tx: &rusqlite::Transaction<'_>,
        service: &Service,
        audience: &str,
    ) -> Result<Option<LocalSelection>> {
        let exists:bool=tx.query_row("SELECT EXISTS (SELECT 1 FROM sqlite_master WHERE type='table' AND name='local_releases')",[],|row|row.get(0))?;
        if !exists {
            return Ok(None);
        }
        let record: Option<(Vec<u8>, Vec<u8>)> = tx
            .query_row(
                "SELECT operator,approval FROM local_releases WHERE service_id=?1",
                [service.id.to_string()],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        let Some((key, raw)) = record else {
            return Ok(None);
        };
        let operator = VerifyingKey::from_bytes(key.as_slice().try_into()?)?;
        let approval: SignedRelease = serde_json::from_slice(&raw)?;
        let pool = service.pool_id.context("local release has no pool")?;
        let verified = approval.verify(&operator, pool, audience, now_ms())?;
        let r = verified.release();
        let fingerprint = hex::encode(r.digest()?);
        ensure!(
            r.policy == actr_protocol::verifier::compute::POLICY_VERSION
                && request(tx, &format!("local-release:{fingerprint}"), &fingerprint)?
                    == Some(service.id.to_string())
                && service.id == r.service_id
                && service.resources() == r.resources
                && service.name == r.package.name
                && serde_json::to_value(&r.package)? == serde_json::to_value(&service.package)?
                && service.package.publisher_id.is_none(),
            "changed local release"
        );
        Ok(Some(LocalSelection {
            manifest: decode_digest(&r.manifest_sha256).context("invalid local manifest digest")?,
            caller: r.caller_type.clone(),
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::{Artifact, Backend, Capacity, Package, Resources, local::Release};
    use base64::{Engine, engine::general_purpose::STANDARD};
    use ed25519_dalek::SigningKey;
    use uuid::Uuid;

    #[test]
    fn only_an_approved_local_service_can_initialize_without_a_companion() -> Result<()> {
        let home = tempfile::tempdir()?;
        let store = Store::open(&home.path().join("asp.db"))?;
        let pool = Uuid::new_v4();
        let service = Uuid::new_v4();
        let profile = "actr.container/1";
        let capacity = Capacity {
            backend: Backend::Vm,
            architecture: "x86_64".into(),
            cpu_millis: 8000,
            memory_bytes: 16 << 30,
            storage_bytes: 16 << 30,
            profiles: vec![profile.into()],
            storage_class: None,
            kubernetes: None,
        };
        store.tx(|tx| {
            tx.execute(
                "INSERT INTO pools VALUES (?1,'Fixture','fixture',1,?2,?3)",
                params![
                    pool.to_string(),
                    serde_json::to_string(&capacity)?,
                    super::super::now()
                ],
            )?;
            Ok(())
        })?;
        let publisher = SigningKey::from_bytes(&[42; 32]).verifying_key().to_bytes();
        let operator = SigningKey::from_bytes(&[21; 32]);
        let now = now_ms();
        let release = Release {
            service_id: service,
            pool_id: pool,
            audience: "pool.example".into(),
            policy: actr_protocol::verifier::compute::POLICY_VERSION.into(),
            public_only: true,
            issued_ms: now - 1000,
            expires_ms: now + 60000,
            package: Package {
                name: "demo".into(),
                profile: profile.into(),
                publisher_id: None,
                front: None,
                service: Artifact {
                    actor_type: "example.org/model@1.0.0".into(),
                    public_key: STANDARD.encode(publisher),
                    key_id: actr_pack::compute_key_id(&publisher),
                    sha256: "01".repeat(32),
                },
            },
            size: 4096,
            resources: Resources::for_profile(profile),
            caller_type: "example.org/client@1.0.0".into(),
            manifest_sha256: "02".repeat(32),
            rpc_sha256: "03".repeat(32),
            oci_sha256: "04".repeat(32),
            model_sha256: "05".repeat(32),
            hardware_profile_sha256: "06".repeat(32),
        };
        let signed = release.clone().sign(&operator)?;
        for _ in 0..2 {
            assert_eq!(
                store.prepare_local(&signed, &operator.verifying_key())?.id,
                service
            );
        }
        let mut collision = release.clone();
        collision.caller_type = "example.org/other@1.0.0".into();
        assert!(
            store
                .prepare_local(&collision.sign(&operator)?, &operator.verifying_key())
                .is_err()
        );
        let lease = store.reserve(service, pool)?.lease_id.unwrap();
        assert!(
            store
                .initialize(service, lease, "open", &release.audience, true)
                .is_err()
        );
        assert!(
            store
                .initialize(service, lease, "wrong", "other.example", false)
                .is_err()
        );
        let op = store.initialize(service, lease, "local", &release.audience, false)?;
        assert_eq!(op.service_id, service);
        assert!(store.service(service)?.package.front.is_none());
        Ok(())
    }
}
