//! Retain the independently authenticated manifest commitment with its
//! placement. Never substitute an absent package in the download catalog.
use super::{NewService, Service, Store, load_service, remember, request};
use actr_protocol::verifier::{decode_digest, now_ms};
use anyhow::{Context, Result, ensure};
use asp_protocol::local::SignedRelease;
use ed25519_dalek::VerifyingKey;
use rusqlite::{OptionalExtension, params};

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
                    let service = self.configured_service(
                        tx,
                        r.package.name.clone(),
                        NewService {
                            package: r.package.clone(),
                            pool: r.pool_id,
                            resources: r.resources,
                            configuration: Default::default(),
                        },
                    )?;
                    super::save_service(tx, &service)?;
                    remember(tx, &key, &fingerprint, service.id)?;
                    service
                }
            };
            ensure!(
                service.pool_id == Some(r.pool_id)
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

    pub(crate) fn local_manifest_digest(
        &self,
        service: &Service,
        audience: &str,
    ) -> Result<Option<[u8; 32]>> {
        self.tx(|tx|{
            let exists:bool=tx.query_row("SELECT EXISTS (SELECT 1 FROM sqlite_master WHERE type='table' AND name='local_releases')",[],|row|row.get(0))?;
            if !exists {return Ok(None);}
            let record:Option<(Vec<u8>,Vec<u8>)>=tx.query_row(
                "SELECT operator,approval FROM local_releases WHERE service_id=?1",
                [service.id.to_string()],|row|Ok((row.get(0)?,row.get(1)?))
            ).optional()?;
            let Some((key,raw))=record else {return Ok(None)};
            let operator=VerifyingKey::from_bytes(key.as_slice().try_into()?)?;
            let approval:SignedRelease=serde_json::from_slice(&raw)?;
            let pool=service.pool_id.context("local release has no pool")?;
            let verified=approval.verify(&operator,pool,audience,now_ms())?;
            let r=verified.release();
            let fingerprint=hex::encode(r.digest()?);
            ensure!(r.policy==actr_protocol::verifier::compute::POLICY_VERSION && request(tx,&format!("local-release:{fingerprint}"),&fingerprint)?==Some(service.id.to_string())
                && service.resources()==r.resources
                && service.name==r.package.name
                && serde_json::to_value(&r.package)?==serde_json::to_value(&service.package)?
                && service.package.publisher_id.is_none(),
                "changed local release");
            Ok(Some(decode_digest(&r.manifest_sha256).context("invalid local manifest digest")?))
        })
    }
}
