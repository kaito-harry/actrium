//! Prepare an explicitly selected, externally stored package without importing
//! its archive into the control plane. Only the trusted local operator calls this.
use super::{
    NewService, Store, direct_deployment, fresh_vm, load_service, remember, request, save_service,
};
use anyhow::{Context, Result, ensure};
use asp_protocol::{
    authorization::FreshBootBinding,
    local::{Release, checked_lock},
};
use uuid::Uuid;

impl Store {
    /// The administrator independently pins the Publisher, archive hash and
    /// byte count in the release. Preparation does not authorize delivery.
    pub fn prepare_direct_package(
        &self,
        boot: &FreshBootBinding,
        release: &Release,
        manifest: &[u8],
        signature: &[u8],
        lock: Option<&str>,
    ) -> Result<Uuid> {
        boot.check().map_err(anyhow::Error::msg)?;
        let id = boot.service_id;
        ensure!(
            release.pool_id == boot.pool_id
                && release.service_id == id
                && release.package.profile == "actr.container/1"
                && release.package.front.is_none()
                && release.package.publisher_id.is_none()
                && release.public_only
                && !release.guest_log,
            "release does not select this confidential placement"
        );
        let verified = release.verify_metadata(manifest, signature)?;
        checked_lock(&verified, lock)?;
        let key = format!("direct-package:{id}");
        let fingerprint = hex::encode(release.digest()?);
        self.placement_tx(|tx| {
            let current = direct_deployment::fresh_test_pool(tx, boot.pool_id)?
                .context("approve the Fresh boot first")?;
            ensure!(
                &current == boot && fresh_vm::ready(tx, boot.pool_id, Some(id))?,
                "boot or broker not ready"
            );
            if let Some(saved) = request(tx, &key, &fingerprint)? {
                let service = load_service(tx, saved.parse()?)?;
                ensure!(
                    service.id == id
                        && service.pool_id == Some(boot.pool_id)
                        && service.package == release.package,
                    "prepared selection changed"
                );
                return Ok(id);
            }
            let service = self.configured_service_with_id(
                tx,
                release.package.name.clone(),
                NewService {
                    package: release.package.clone(),
                    pool: boot.pool_id,
                    resources: release.resources,
                    configuration: Default::default(),
                },
                id,
            )?;
            save_service(tx, &service)?;
            remember(tx, &key, &fingerprint, id)?;
            Ok(service.id)
        })
    }
}
