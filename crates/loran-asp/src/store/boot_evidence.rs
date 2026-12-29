//! Administrator-staged inputs and untrusted observations for one registered boot.
//! No row here can activate an assignment or authorize package delivery.
use super::{
    Store, authenticated_pool_key,
    direct_deployment::{check_agent, fresh_test_pool},
};
use anyhow::{Context, Result, ensure};
use asp_protocol::{
    authorization::FreshBootBinding,
    boot_evidence::{BootEvidence, BootMaterials},
};
use rusqlite::{Connection, OptionalExtension, params};
use uuid::Uuid;

pub(super) fn ensure_schema(db: &Connection) -> Result<()> {
    db.execute_batch(
        "CREATE TABLE IF NOT EXISTS fresh_boot_reviews (
            pool_id TEXT NOT NULL REFERENCES pools(id),
            service_id TEXT NOT NULL,
            host BLOB NOT NULL CHECK(length(host)=32),
            materials TEXT NOT NULL,
            evidence TEXT,
            PRIMARY KEY(pool_id, service_id, host)
        );",
    )?;
    Ok(())
}

fn current(db: &Connection, boot: &FreshBootBinding) -> Result<()> {
    boot.check().map_err(anyhow::Error::msg)?;
    ensure!(
        fresh_test_pool(db, boot.pool_id)?.as_ref() == Some(boot)
            && authenticated_pool_key(db, boot.pool_id)? == boot.agent_spki_sha256,
        "boot is not currently bound"
    );
    Ok(())
}

fn materials(db: &Connection, boot: &FreshBootBinding) -> Result<Option<BootMaterials>> {
    let raw: Option<String> = db
        .query_row(
            "SELECT materials FROM fresh_boot_reviews
         WHERE pool_id=?1 AND service_id=?2 AND host=?3",
            params![
                boot.pool_id.to_string(),
                boot.service_id.to_string(),
                boot.host_identity_sha256
            ],
            |row| row.get(0),
        )
        .optional()?;
    raw.map(|s| {
        let input: BootMaterials = serde_json::from_str(&s)?;
        input.check()?;
        Ok(input)
    })
    .transpose()
}

fn evidence(db: &Connection, boot: &FreshBootBinding) -> Result<Option<BootEvidence>> {
    let raw: Option<String> = db
        .query_row(
            "SELECT evidence FROM fresh_boot_reviews
         WHERE pool_id=?1 AND service_id=?2 AND host=?3 AND evidence IS NOT NULL",
            params![
                boot.pool_id.to_string(),
                boot.service_id.to_string(),
                boot.host_identity_sha256
            ],
            |row| row.get(0),
        )
        .optional()?;
    raw.map(|s| {
        let report: BootEvidence = serde_json::from_str(&s)?;
        ensure!(&report.boot == boot, "unrelated boot report");
        Ok(report)
    })
    .transpose()
}

impl Store {
    /// Stage a single immutable input set for a boot previously bound by an operator.
    pub fn set_boot_materials(
        &self,
        boot: &FreshBootBinding,
        inputs: &BootMaterials,
    ) -> Result<()> {
        inputs.check()?;
        self.placement_tx(|tx| {
            current(tx, boot)?;
            if let Some(prior) = materials(tx, boot)? {
                ensure!(prior == *inputs, "boot materials are already pinned");
                return Ok(());
            }
            tx.execute(
                "INSERT INTO fresh_boot_reviews(pool_id,service_id,host,materials)
                 VALUES(?1,?2,?3,?4)",
                params![
                    boot.pool_id.to_string(),
                    boot.service_id.to_string(),
                    boot.host_identity_sha256,
                    serde_json::to_string(inputs)?
                ],
            )?;
            Ok(())
        })
    }

    /// Read the approved inputs from a trusted local administration process.
    pub fn boot_materials(&self, boot: &FreshBootBinding) -> Result<Option<BootMaterials>> {
        self.read_tx(|tx| {
            current(tx, boot)?;
            materials(tx, boot)
        })
    }

    /// Return the first submitted observation for independent, external appraisal.
    pub fn boot_evidence(&self, boot: &FreshBootBinding) -> Result<Option<BootEvidence>> {
        self.read_tx(|tx| {
            current(tx, boot)?;
            let Some(report) = evidence(tx, boot)? else {
                return Ok(None);
            };
            report.check(&materials(tx, boot)?.context("missing boot materials")?)?;
            Ok(Some(report))
        })
    }

    pub(crate) fn boot_materials_for_agent(
        &self,
        pool: Uuid,
        cert: &str,
        spki: [u8; 32],
        boot: &FreshBootBinding,
    ) -> Result<Option<BootMaterials>> {
        self.read_tx(|tx| {
            check_agent(tx, pool, cert, spki)?;
            ensure!(
                pool == boot.pool_id && spki == boot.agent_spki_sha256,
                "unrelated Agent"
            );
            current(tx, boot)?;
            materials(tx, boot)
        })
    }

    pub(crate) fn observe_boot_evidence(
        &self,
        pool: Uuid,
        cert: &str,
        spki: [u8; 32],
        report: &BootEvidence,
    ) -> Result<()> {
        let boot = &report.boot;
        let inputs = self
            .boot_materials_for_agent(pool, cert, spki, boot)?
            .context("missing operator challenge")?;
        // Decode public evidence outside the write transaction.
        report.check(&inputs)?;
        let document = serde_json::to_string(report)?;
        self.placement_tx(|tx| {
            check_agent(tx, pool, cert, spki)?;
            current(tx, boot)?;
            ensure!(
                materials(tx, boot)?.as_ref() == Some(&inputs),
                "boot inputs changed"
            );
            if let Some(prior) = evidence(tx, boot)? {
                // A retry can carry fresh vendor evidence for the same challenge.
                // Preserve the original observation an administrator may be reviewing.
                ensure!(
                    prior.launcher == report.launcher
                        && prior.challenge == report.challenge
                        && prior.inventory == report.inventory,
                    "conflicting boot observation"
                );
                return Ok(());
            }
            ensure!(
                tx.execute(
                    "UPDATE fresh_boot_reviews SET evidence=?4
                 WHERE pool_id=?1 AND service_id=?2 AND host=?3 AND evidence IS NULL",
                    params![
                        pool.to_string(),
                        boot.service_id.to_string(),
                        boot.host_identity_sha256,
                        document
                    ],
                )? == 1,
                "unable to record boot observation"
            );
            Ok(())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use actr_protocol::{app_profile::jcs, verifier::hash_bytes};
    use asp_protocol::boot_evidence::EvidenceRequest;
    use base64::{Engine, engine::general_purpose::STANDARD};
    use serde_json::json;

    fn fixture() -> Result<(tempfile::TempDir, Store, FreshBootBinding, BootMaterials)> {
        let dir = tempfile::tempdir()?;
        let store = Store::open(&dir.path().join("store.db"))?;
        let boot = FreshBootBinding {
            pool_id: Uuid::new_v4(),
            service_id: Uuid::new_v4(),
            agent_spki_sha256: [3; 32],
            host_identity_sha256: [2; 32],
            rootfs_sha256: [1; 32],
        };
        store.placement_tx(|tx| {
            tx.execute(
                "INSERT INTO pools(id,name,certificate_hash,enabled,capacity,last_seen)
                 VALUES (?1,'Test pool','cert',1,'{}',?2)",
                params![boot.pool_id.to_string(), super::super::now()],
            )?;
            tx.execute(
                "INSERT INTO pool_agent_keys VALUES (?1,'cert',?2)",
                params![boot.pool_id.to_string(), boot.agent_spki_sha256],
            )?;
            Ok(())
        })?;
        let inputs = BootMaterials {
            relay_host: "test.example".into(),
            relay_address: "192.0.2.4".parse()?,
            challenge: [4; 32],
            workload: json!({
                "service":"test.example/example@1.0.0","entry":"/app/example","runtime_dir":"/opt/runtime",
                "oci":"bin/example.oci.tar","contract":"proto/example.proto",
                "index":"resources/index","model_prefix":"resources/model/",
                "runtime":"resources/runtime.squashfs","routes":["example.v1.Test.Call"]
            }),
        };
        Ok((dir, store, boot, inputs))
    }

    fn synthetic_report(boot: &FreshBootBinding, inputs: &BootMaterials) -> BootEvidence {
        let hash = hex::encode([5; 32]);
        let mut report = BootEvidence {
            boot: boot.clone(),
            challenge: inputs.challenge,
            launcher: ed25519_dalek::SigningKey::from_bytes(&[13; 32])
                .verifying_key()
                .to_bytes(),
            inventory: json!({
                "tools":{"actr":hash},"drivers":{"nvidia-smi":hash},
                "policy":hash,"workload":hex::encode(hash_bytes(jcs(&inputs.workload).as_bytes())),
                "smi":hash,"nvat":hash,"nvat_library":hash,"kernel":"6.1.0","device":hash,
                "driver":hash,"driver_version":"1.2.3","umoci":hash,
            }),
            ccel: STANDARD.encode([6]),
            tdx_quote: String::new(),
            gpu: String::new(),
        };
        let binding = report.binding(inputs);
        let gpu=json!([{"nonce":hex::encode(binding.gpu_nonce),"arch":"HOPPER","certificate":"AQ==","evidence":"Ag=="}]).to_string();
        let mut quote = [0u8; 1024];
        quote[0] = 5;
        quote[4] = 0x81;
        quote[48..54].copy_from_slice(&[3, 0, 136, 2, 0, 0]);
        quote[574..638].copy_from_slice(&binding.report_data(gpu.as_bytes()));
        report.gpu = STANDARD.encode(gpu);
        report.tdx_quote = STANDARD.encode(quote);
        report
    }

    #[test]
    fn bound_observation_is_immutable_and_never_authorizes_a_deployment() -> Result<()> {
        let (dir, store, boot, inputs) = fixture()?;
        let pool = boot.pool_id;
        let key = boot.agent_spki_sha256;
        assert!(store.set_boot_materials(&boot, &inputs).is_err());
        store.register_fresh_test_pool(&boot)?;
        assert!(
            store
                .boot_materials_for_agent(pool, "cert", key, &boot)?
                .is_none()
        );
        let report = synthetic_report(&boot, &inputs);
        assert!(
            store
                .observe_boot_evidence(pool, "cert", key, &report)
                .is_err()
        );
        store.set_boot_materials(&boot, &inputs)?;
        store.set_boot_materials(&boot, &inputs)?;
        let mut changed = inputs.clone();
        changed.challenge = [10; 32];
        assert!(store.set_boot_materials(&boot, &changed).is_err());
        assert!(store.boot_materials_for_agent(pool, "cert", key, &boot)? == Some(inputs.clone()));
        let mut foreign = boot.clone();
        foreign.host_identity_sha256 = [8; 32];
        assert!(
            store
                .boot_materials_for_agent(pool, "cert", key, &foreign)
                .is_err()
        );
        assert!(
            store
                .observe_boot_evidence(pool, "other", key, &report)
                .is_err()
        );
        assert!(
            store
                .observe_boot_evidence(pool, "cert", [9; 32], &report)
                .is_err()
        );
        assert!(
            store
                .observe_boot_evidence(Uuid::new_v4(), "cert", key, &report)
                .is_err()
        );
        assert!(store.boot_evidence(&boot)?.is_none());
        store.observe_boot_evidence(pool, "cert", key, &report)?;
        let mut retry = synthetic_report(&boot, &inputs);
        retry.ccel = STANDARD.encode([12]);
        store.observe_boot_evidence(pool, "cert", key, &retry)?;
        let reader = Store::open_read_only(&dir.path().join("store.db"))?;
        assert_eq!(reader.boot_evidence(&boot)?.unwrap().ccel, report.ccel);
        assert!(reader.boot_evidence(&foreign).is_err());
        store.read_tx(|tx| {
            let count: u64 = tx.query_row(
                "SELECT COUNT(*) FROM direct_deployment_approvals",
                [],
                |r| r.get(0),
            )?;
            assert_eq!(count, 0);
            Ok(())
        })?;
        store.placement_tx(|tx| {
            tx.execute("UPDATE pools SET enabled=0", [])?;
            Ok(())
        })?;
        assert!(
            store
                .boot_materials_for_agent(pool, "cert", key, &boot)
                .is_err()
        );
        assert!(reader.boot_evidence(&boot).is_err());
        Ok(())
    }

    #[test]
    fn reject_unbound_bytes_and_non_public_fields() -> Result<()> {
        let (_dir, _store, boot, inputs) = fixture()?;
        let mut report = synthetic_report(&boot, &inputs);
        report.check(&inputs)?;
        let mut request = serde_json::to_value(EvidenceRequest {
            nonce: [3; 32],
            evidence: synthetic_report(&boot, &inputs),
        })?;
        assert!(serde_json::from_value::<EvidenceRequest>(request.clone()).is_ok());
        let wire = serde_json::to_string(&request)?;
        assert!(serde_json::from_str::<EvidenceRequest>(&wire).is_ok());
        let duplicate = wire.replacen('{', r#"{"nonce":null,"#, 1);
        assert!(serde_json::from_str::<EvidenceRequest>(&duplicate).is_err());
        request["unexpected"] = json!("unexpected");
        assert!(serde_json::from_value::<EvidenceRequest>(request).is_err());
        let mut wrong = inputs.clone();
        wrong.relay_host = "other.example".into();
        assert!(wrong.check().is_err());
        wrong = inputs.clone();
        wrong.workload["credentials"] = json!("not accepted");
        assert!(wrong.check().is_err());
        report.inventory["unrelated"] = json!("unrelated");
        assert!(report.check(&inputs).is_err());
        report
            .inventory
            .as_object_mut()
            .unwrap()
            .remove("unrelated");
        let mut raw = STANDARD.decode(&report.gpu)?;
        raw.push(b' ');
        report.gpu = STANDARD.encode(raw);
        assert!(report.check(&inputs).is_err());
        let mut stale = synthetic_report(&boot, &inputs);
        stale.challenge = [9; 32];
        assert!(stale.check(&inputs).is_err());
        let mut huge = synthetic_report(&boot, &inputs);
        huge.ccel = STANDARD.encode(vec![1; 65537]);
        assert!(huge.check(&inputs).is_err());
        Ok(())
    }
}
