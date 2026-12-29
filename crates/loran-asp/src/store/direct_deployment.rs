//! Durable administrator approval for explicitly provisioned fresh Test pools.
//! Legacy Operator-managed releases never use this approval path.

use super::{
    Connection, OptionalExtension, Phase, Service, Store, Task, authenticated_pool_key,
    load_operation, load_service,
};
use crate::protocol::Action;
use anyhow::{Context, Result, ensure};
use asp_protocol::authorization::{
    DirectDeploymentApproval, DirectDeploymentQuery, DirectDeploymentResponse, FreshBootBinding,
    FreshBootQuery, FreshBootResponse, FreshBootState,
};
use rusqlite::params;
use uuid::Uuid;

pub(super) fn ensure_schema(db: &Connection) -> Result<()> {
    db.execute_batch(
        "CREATE TABLE IF NOT EXISTS fresh_test_boots (
            pool_id TEXT PRIMARY KEY REFERENCES pools(id),
            boot_identity BLOB NOT NULL UNIQUE CHECK(length(boot_identity)=32),
            binding TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS fresh_boot_observations (
            pool_id TEXT PRIMARY KEY REFERENCES pools(id),
            agent_spki_sha256 BLOB NOT NULL CHECK(length(agent_spki_sha256)=32),
            host_identity_sha256 BLOB NOT NULL CHECK(length(host_identity_sha256)=32),
            rootfs_sha256 BLOB NOT NULL CHECK(length(rootfs_sha256)=32),
            service_id TEXT,
            last_seen INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS retired_fresh_boots (
            boot_identity BLOB PRIMARY KEY CHECK(length(boot_identity)=32),
            pool_id TEXT NOT NULL REFERENCES pools(id),
            successor BLOB NOT NULL CHECK(length(successor)=32)
        );
        CREATE TABLE IF NOT EXISTS direct_deployment_approvals (
            service_id TEXT PRIMARY KEY REFERENCES services(id),
            pool_id TEXT NOT NULL UNIQUE REFERENCES pools(id),
            generation INTEGER NOT NULL CHECK(generation>0),
            previous_revision INTEGER NOT NULL CHECK(previous_revision>=0),
            digest BLOB NOT NULL CHECK(length(digest)=32),
            document TEXT NOT NULL,
            state TEXT NOT NULL CHECK(state IN ('active','revoked'))
        );
        CREATE TABLE IF NOT EXISTS direct_deployment_metadata (
            service_id TEXT PRIMARY KEY REFERENCES direct_deployment_approvals(service_id),
            manifest TEXT NOT NULL,
            signature BLOB NOT NULL CHECK(length(signature)=64),
            manifest_lock TEXT
        );",
    )?;
    // Older stores keyed registrations by unique disk UUIDs. Keep their
    // records untouched and reserve their pool and boot IDs. An old grant
    // must never become a boot-only grant or fall back to ordinary dispatch.
    if db.table_exists(None, "fresh_test_pools")? {
        db.execute_batch(
            "INSERT OR IGNORE INTO fresh_test_boots(pool_id,boot_identity,binding)
             SELECT pool_id,boot_identity,'{}' FROM fresh_test_pools;",
        )?;
    }
    Ok(())
}

pub(super) fn fresh_test_pool(db: &Connection, pool: Uuid) -> Result<Option<FreshBootBinding>> {
    let raw: Option<String> = db
        .query_row(
            "SELECT binding FROM fresh_test_boots WHERE pool_id=?1",
            [pool.to_string()],
            |row| row.get(0),
        )
        .optional()?;
    raw.map(|raw| {
        let binding: FreshBootBinding = serde_json::from_str(&raw)
            .context("invalid boot binding or legacy pool requires fresh enrollment")?;
        binding.check().map_err(anyhow::Error::msg)?;
        ensure!(binding.pool_id == pool, "wrong fresh pool binding");
        Ok(binding)
    })
    .transpose()
}

pub(super) fn check_agent(
    db: &Connection,
    pool: Uuid,
    certificate: &str,
    spki: [u8; 32],
) -> Result<()> {
    let registered: bool = db.query_row(
        "SELECT EXISTS(SELECT 1 FROM pools WHERE id=?1 AND certificate_hash=?2 AND enabled=1)",
        params![pool.to_string(), certificate],
        |row| row.get(0),
    )?;
    ensure!(
        registered && authenticated_pool_key(db, pool)? == spki,
        "unrelated Agent certificate"
    );
    Ok(())
}

struct ApprovalRecord {
    approval: DirectDeploymentApproval,
    active: bool,
    previous_revision: u64,
}

pub struct DirectDeploymentMetadata {
    pub approval: DirectDeploymentApproval,
    pub manifest: String,
    pub signature: Vec<u8>,
    pub manifest_lock: Option<String>,
}

/// Last mTLS-authenticated report. Never use an observation as a boot grant.
#[derive(Clone, Debug, serde::Serialize)]
pub struct FreshBootObservation {
    pub pool_id: Uuid,
    pub agent_spki_sha256: [u8; 32],
    pub host_identity_sha256: [u8; 32],
    pub rootfs_sha256: [u8; 32],
    pub service_id: Option<Uuid>,
    /// Unix seconds, measured by ASP.
    pub last_seen: u64,
    /// Whether these facts match an independently approved binding.
    pub approved: bool,
}

fn current_row(db: &Connection, service: Uuid) -> Result<Option<ApprovalRecord>> {
    let row = db.query_row(
        "SELECT generation,digest,document,state,previous_revision FROM direct_deployment_approvals WHERE service_id=?1",
        [service.to_string()],
        |row| Ok((row.get::<_, u64>(0)?, row.get::<_, Vec<u8>>(1)?, row.get::<_, String>(2)?, row.get::<_, String>(3)?, row.get::<_, u64>(4)?)),
    ).optional()?;
    let Some((generation, digest, raw, state, previous_revision)) = row else {
        return Ok(None);
    };
    let approval: DirectDeploymentApproval = serde_json::from_str(&raw)?;
    ensure!(
        approval.boot.service_id == service
            && generation == approval.deployment.generation
            && digest == approval.digest().map_err(anyhow::Error::msg)?
            && matches!(state.as_str(), "active" | "revoked"),
        "inconsistent direct deployment approval"
    );
    Ok(Some(ApprovalRecord {
        approval,
        active: state == "active",
        previous_revision,
    }))
}

fn check_assignment(
    db: &Connection,
    service: &Service,
    approval: &DirectDeploymentApproval,
) -> Result<()> {
    let approved = &approval.deployment;
    ensure!(
        fresh_test_pool(db, approved.pool)?.as_ref() == Some(&approval.boot)
            && authenticated_pool_key(db, approved.pool)? == approval.boot.agent_spki_sha256
            && service.id == approved.service
            && service.pool_id == Some(approved.pool)
            && service.package.profile == "actr.container/1"
            && service.package.service.sha256 == hex::encode(approved.archive)
            && service.realm.as_deref() == Some(approved.realm.as_str())
            && actr_protocol::uri::parse_realm_name(&approved.realm).is_ok(),
        "direct deployment approval does not match current placement"
    );
    let assignment = service
        .deployment
        .as_ref()
        .context("missing prepared deployment")?;
    ensure!(
        approval.matches_assignment(assignment),
        "direct deployment approval does not match current application"
    );
    Ok(())
}

pub(super) fn approved_dispatch(
    db: &Connection,
    service: &Service,
    task: &Task,
) -> Result<Option<DirectDeploymentApproval>> {
    let Some(record) = current_row(db, service.id)? else {
        return Ok(None);
    };
    if !record.active
        || task.revision <= record.previous_revision
        || !record.approval.matches_task(task)
    {
        return Ok(None);
    }
    check_assignment(db, service, &record.approval)?;
    Ok(Some(record.approval))
}

pub(super) fn current_approval(
    tx: &rusqlite::Transaction<'_>,
    service_id: Uuid,
    operation_id: Uuid,
    revision: u64,
) -> Result<(DirectDeploymentApproval, Action)> {
    let record = current_row(tx, service_id)?.context("deployment not approved")?;
    let service = load_service(tx, service_id)?;
    let operation = load_operation(tx, operation_id)?;
    ensure!(
        record.active
            && revision > record.previous_revision
            && operation.id == operation_id
            && operation.service_id == service_id
            && operation.revision == revision
            && service.revision == revision
            && matches!(operation.action, Action::Start | Action::Restart)
            && operation.claimed
            && !operation.needs_realm
            && !operation.cancel_deployment
            && matches!(
                (operation.phase, service.state.as_str()),
                (Phase::Running, "pending") | (Phase::Succeeded, "running")
            ),
        "no current direct deployment approval for this operation"
    );
    check_assignment(tx, &service, &record.approval)?;
    Ok((record.approval, operation.action))
}

pub(super) fn approval_for_cleanup(
    tx: &rusqlite::Transaction<'_>,
    service_id: Uuid,
    revision: u64,
) -> Result<DirectDeploymentApproval> {
    let record = current_row(tx, service_id)?.context("deployment not approved")?;
    ensure!(
        revision > record.previous_revision,
        "no direct deployment approval for this revision"
    );
    Ok(record.approval)
}

// A new boot must keep the independently approved OS, pool key and Service.
fn same_placement(prior: &FreshBootBinding, next: &FreshBootBinding) -> bool {
    let mut expected = prior.clone();
    expected.host_identity_sha256 = next.host_identity_sha256;
    expected == *next
}

fn register_boot(tx: &rusqlite::Transaction<'_>, binding: &FreshBootBinding) -> Result<()> {
    ensure!(
        authenticated_pool_key(tx, binding.pool_id)? == binding.agent_spki_sha256,
        "fresh pool identity is not authenticated"
    );
    if let Some(prior) = fresh_test_pool(tx, binding.pool_id)? {
        ensure!(
            &prior == binding,
            "existing pool requires explicit boot reauthorization"
        );
        return Ok(());
    }
    ensure!(
        !tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM retired_fresh_boots WHERE boot_identity=?1)",
            [binding.host_identity_sha256.as_slice()],
            |row| row.get::<_, bool>(0),
        )?,
        "retired boot identity"
    );
    super::fresh_vm::admit_binding(tx, binding)?;
    let occupied: bool = tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM pool_authorizations WHERE pool_id=?1)
         OR EXISTS(SELECT 1 FROM fixed_pool_services WHERE pool_id=?1)
         OR EXISTS(SELECT 1 FROM accelerator_leases WHERE pool_id=?1 AND state!='released')
         OR EXISTS(SELECT 1 FROM local_releases lr JOIN services s ON s.id=lr.service_id WHERE json_extract(s.document,'$.pool_id')=?1)
         OR EXISTS(SELECT 1 FROM pool_packages WHERE pool=?1)
         OR EXISTS(SELECT 1 FROM package_probes WHERE pool=?1)
         OR EXISTS(SELECT 1 FROM services WHERE json_extract(document,'$.pool_id')=?1 AND json_extract(document,'$.state')='running')
         OR EXISTS(SELECT 1 FROM operations o JOIN services s ON s.id=o.service_id WHERE json_extract(s.document,'$.pool_id')=?1 AND json_extract(s.document,'$.state')!='deleted' AND json_extract(o.document,'$.claimed')=1)",
        [binding.pool_id.to_string()], |row| row.get(0),
    )?;
    ensure!(
        !occupied,
        "only a newly enrolled pool may use direct Test approval"
    );
    tx.execute(
        "UPDATE pools SET fresh_asp=1,ready_boot=NULL WHERE id=?1",
        [binding.pool_id.to_string()],
    )?;
    tx.execute(
        "INSERT INTO fresh_test_boots(pool_id,boot_identity,binding)
         VALUES(?1,?2,?3)",
        params![
            binding.pool_id.to_string(),
            binding.host_identity_sha256.as_slice(),
            serde_json::to_string(binding)?
        ],
    )?;
    Ok(())
}

fn replace_boot(
    tx: &rusqlite::Transaction<'_>,
    previous_boot: [u8; 32],
    binding: &FreshBootBinding,
) -> Result<()> {
    let next = binding.host_identity_sha256;
    ensure!(previous_boot != next, "expected a new boot");
    let pool = binding.pool_id;
    let prior = fresh_test_pool(tx, pool)?.context("unregistered fresh pool")?;
    ensure!(
        same_placement(&prior, binding)
            && authenticated_pool_key(tx, pool)? == binding.agent_spki_sha256,
        "different pool key, Service or OS"
    );
    if prior == *binding {
        ensure!(
            tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM retired_fresh_boots
                 WHERE pool_id=?1 AND boot_identity=?2 AND successor=?3)",
                params![pool.to_string(), previous_boot.as_slice(), next.as_slice()],
                |row| row.get::<_, bool>(0)
            )?,
            "unexpected prior boot"
        );
        return Ok(());
    }
    ensure!(
        prior.host_identity_sha256 == previous_boot,
        "stale boot transition"
    );
    // A request accepted just before a reboot may still be unclaimed.
    // Cancel only an unclaimed start or restart that began from a stopped Service.
    super::fresh_vm::cancel_stale_start(tx, &prior)?;
    let blocked: bool = tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM retired_fresh_boots WHERE boot_identity=?1)
         OR EXISTS(SELECT 1 FROM accelerator_leases WHERE pool_id=?2 AND state!='released')
         OR EXISTS(SELECT 1 FROM services WHERE json_extract(document,'$.pool_id')=?2
                   AND coalesce(json_extract(document,'$.state'),'') NOT IN ('stopped','available','deleted'))",
        params![next.as_slice(), pool.to_string()], |row| row.get(0),
    )?;
    ensure!(!blocked, "retired boot or undrained pool");
    tx.execute(
        "INSERT INTO retired_fresh_boots(boot_identity,pool_id,successor) VALUES(?1,?2,?3)",
        params![previous_boot.as_slice(), pool.to_string(), next.as_slice()],
    )?;
    super::fresh_vm::withdraw(tx, pool)?;
    // Keep the generation floor even when revoking a previous approval.
    tx.execute(
        "UPDATE direct_deployment_approvals SET state='revoked' WHERE pool_id=?1",
        [pool.to_string()],
    )?;
    ensure!(
        tx.execute(
            "UPDATE fresh_test_boots SET boot_identity=?1,binding=?2
             WHERE pool_id=?3 AND boot_identity=?4",
            params![
                next.as_slice(),
                serde_json::to_string(binding)?,
                pool.to_string(),
                previous_boot.as_slice()
            ]
        )? == 1,
        "boot changed during reauthorization"
    );
    Ok(())
}

impl Store {
    /// Read the exact current approval for an independently pinned deployment.
    /// This does not authorize a runtime instance, operation or accelerator.
    pub fn require_current_direct_test_approval(
        &self,
        expected: &DirectDeploymentApproval,
    ) -> Result<[u8; 32]> {
        self.read_tx(|tx| {
            let service = load_service(tx, expected.boot.service_id)?;
            let record = current_row(tx, service.id)?.context("deployment not approved")?;
            ensure!(
                record.active && &record.approval == expected,
                "direct approval expired or changed"
            );
            check_assignment(tx, &service, expected)?;
            expected.digest().map_err(anyhow::Error::msg)
        })
    }

    /// Optionally stage a verified boot before deployment, for example to
    /// prepare the service inventory. An Agent cannot perform this operation.
    pub fn register_fresh_test_pool(&self, binding: &FreshBootBinding) -> Result<()> {
        binding.check().map_err(anyhow::Error::msg)?;
        self.placement_tx(|tx| register_boot(tx, binding))
    }

    /// Explicitly stage a later appraised boot of a drained pool. A trusted
    /// deployment approval may perform the same transition atomically.
    pub fn rebind_fresh_test_pool(
        &self,
        previous_boot: [u8; 32],
        binding: &FreshBootBinding,
    ) -> Result<()> {
        binding.check().map_err(anyhow::Error::msg)?;
        self.placement_tx(|tx| replace_boot(tx, previous_boot, binding))
    }

    /// Record the intended deployment after the Test administrator and the
    /// approved host and Service identity have been authenticated by the caller.
    pub fn approve_direct_test_deployment(
        &self,
        approval: &DirectDeploymentApproval,
        manifest: &str,
        signature: &[u8],
        lock: Option<&str>,
    ) -> Result<()> {
        let verified = approval
            .release
            .verify_metadata(manifest.as_bytes(), signature)?;
        asp_protocol::local::checked_lock(&verified, lock)?;
        self.record_approval(approval, Some((manifest, signature, lock)))
    }

    fn record_approval(
        &self,
        approval: &DirectDeploymentApproval,
        metadata: Option<(&str, &[u8], Option<&str>)>,
    ) -> Result<()> {
        let digest = approval.digest().map_err(anyhow::Error::msg)?;
        self.placement_tx(|tx| {
            // Only this independently authenticated administrative write may
            // advance the boot. Any failed approval rolls back the transition.
            match fresh_test_pool(tx, approval.boot.pool_id)? {
                None => register_boot(tx, &approval.boot)?,
                Some(current) if current != approval.boot => {
                    replace_boot(tx, current.host_identity_sha256, &approval.boot)?;
                }
                _ => {}
            }
            // Rebinding may have canceled a queued start. Read the resulting
            // Service state in this transaction before setting the revision floor.
            let service = load_service(tx, approval.boot.service_id)?;
            check_assignment(tx, &service, approval)?;
            ensure!(!tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM local_releases WHERE service_id=?1)
                     OR EXISTS(SELECT 1 FROM pool_authorizations WHERE pool_id=?2)",
                params![service.id.to_string(), approval.boot.pool_id.to_string()],
                |row| row.get::<_, bool>(0),
            )?, "legacy authorization cannot be replaced by direct Test approval");
            if let Some(prior) = current_row(tx, service.id)? {
                if approval == &prior.approval && prior.active {
                    if let Some((_, _, lock)) = metadata {
                        let existing_lock: Option<String> = tx.query_row(
                            "SELECT manifest_lock FROM direct_deployment_metadata WHERE service_id=?1",
                            [service.id.to_string()],
                            |row| row.get(0),
                        ).optional()?.flatten();
                        ensure!(
                            existing_lock.as_deref() == lock,
                            "direct deployment metadata differs from current approval"
                        );
                    }
                    return Ok(());
                }
                ensure!(
                    approval.deployment.generation > prior.approval.deployment.generation
                        && (prior.approval.boot == approval.boot
                            || (!prior.active && same_placement(&prior.approval.boot, &approval.boot))),
                    "stale approval or different boot binding"
                );
            }
            // Placement admitted the deployment. A boot change reauthorizes
            // that same assignment even if the pool now advertises less capacity.
            let waiting_unclaimed_start = service.state == "pending"
                && tx
                    .query_row(
                        "SELECT document FROM operations WHERE service_id=?1 ORDER BY rowid DESC LIMIT 1",
                        [service.id.to_string()],
                        |row| row.get::<_, String>(0),
                    )
                    .optional()?
                    .map(|raw| serde_json::from_str::<super::Operation>(&raw))
                    .transpose()?
                    .is_some_and(|op| {
                        op.service_id == service.id
                            && op.revision == service.revision
                            && matches!(op.action, Action::Start | Action::Restart)
                            && !op.claimed
                            && !op.needs_realm
                            && !op.cancel_deployment
                            && op.phase == Phase::WaitingForAgent
                    });
            ensure!(
                matches!(service.state.as_str(), "stopped" | "available")
                    || waiting_unclaimed_start,
                "stop the Service before changing direct approval"
            );
            ensure!(!tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM accelerator_leases WHERE pool_id=?1 AND state!='released')",
                [approval.boot.pool_id.to_string()],
                |row| row.get::<_, bool>(0),
            )?, "drain the current accelerator before changing approval");
            let previous_revision = if waiting_unclaimed_start {
                service.revision.saturating_sub(1)
            } else {
                service.revision
            };
            tx.execute(
                "INSERT INTO direct_deployment_approvals(service_id,pool_id,generation,digest,document,state,previous_revision)
                 VALUES(?1,?2,?3,?4,?5,'active',?6)
                 ON CONFLICT(service_id) DO UPDATE SET generation=excluded.generation,digest=excluded.digest,
                     document=excluded.document,state='active',previous_revision=excluded.previous_revision",
                params![service.id.to_string(), approval.boot.pool_id.to_string(), approval.deployment.generation,
                    digest.as_slice(), serde_json::to_string(approval)?, previous_revision],
            )?;
            if let Some((manifest, signature, lock)) = metadata {
                tx.execute(
                    "INSERT INTO direct_deployment_metadata(service_id,manifest,signature,manifest_lock)
                     VALUES(?1,?2,?3,?4) ON CONFLICT(service_id) DO UPDATE SET manifest=excluded.manifest,
                     signature=excluded.signature,manifest_lock=excluded.manifest_lock",
                    params![service.id.to_string(), manifest, signature, lock],
                )?;
            }
            Ok(())
        })
    }

    #[cfg(test)]
    pub(super) fn approve_for_test(&self, approval: &DirectDeploymentApproval) -> Result<()> {
        self.record_approval(approval, None)
    }

    pub fn direct_test_runtime_metadata(
        &self,
        service: Uuid,
        operation: Uuid,
        revision: u64,
    ) -> Result<DirectDeploymentMetadata> {
        self.read_tx(|tx| {
            let (approval, _) = current_approval(tx, service, operation, revision)?;
            let (manifest, signature, manifest_lock) = tx.query_row(
                "SELECT manifest,signature,manifest_lock FROM direct_deployment_metadata WHERE service_id=?1",
                [service.to_string()], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )?;
            Ok(DirectDeploymentMetadata { approval, manifest, signature, manifest_lock })
        })
    }

    /// Recheck approval, assignment and operation against one authority snapshot.
    pub fn current_direct_test_deployment(&self, task: &Task) -> Result<DirectDeploymentApproval> {
        self.read_tx(|tx| {
            let (approval, action) =
                current_approval(tx, task.service_id, task.operation_id, task.revision)?;
            ensure!(
                approval.matches_task(task) && action == task.action,
                "no current direct deployment approval for this operation"
            );
            Ok(approval)
        })
    }

    pub(crate) fn direct_test_deployment_for_agent(
        &self,
        pool: Uuid,
        fingerprint: &str,
        spki: [u8; 32],
        query: DirectDeploymentQuery,
    ) -> Result<DirectDeploymentResponse> {
        query.check().map_err(anyhow::Error::msg)?;
        self.read_tx(|tx| {
            check_agent(tx, pool, fingerprint, spki)?;
            let (approval, _) =
                current_approval(tx, query.service_id, query.operation_id, query.revision)?;
            ensure!(
                approval.boot.pool_id == pool && approval.boot.agent_spki_sha256 == spki,
                "unrelated direct deployment scope"
            );
            Ok(DirectDeploymentResponse { approval, query })
        })
    }

    /// Only an already-claimed start on the currently appraised boot can fetch
    /// an object. The ordinary approval lookup also allows a *running* service
    /// to renew evidence and is intentionally broader.
    pub(crate) fn package_approval_for_agent(
        &self,
        pool: Uuid,
        certificate: &str,
        spki: [u8; 32],
        query: &DirectDeploymentQuery,
    ) -> Result<DirectDeploymentApproval> {
        query.check().map_err(anyhow::Error::msg)?;
        self.read_tx(|tx| {
            check_agent(tx, pool, certificate, spki)?;
            let (approval, _) =
                current_approval(tx, query.service_id, query.operation_id, query.revision)?;
            ensure!(
                approval.boot.pool_id == pool
                    && approval.boot.agent_spki_sha256 == spki
                    && load_operation(tx, query.operation_id)?.phase == Phase::Running
                    && super::fresh_vm::ready(tx, pool, Some(query.service_id))?,
                "no active package delivery for this boot"
            );
            Ok(approval)
        })
    }

    pub fn fresh_boot_observation(&self, pool: Uuid) -> Result<Option<FreshBootObservation>> {
        self.read_tx(|tx| {
            let row = tx.query_row(
                "SELECT agent_spki_sha256,host_identity_sha256,rootfs_sha256,service_id,last_seen
                 FROM fresh_boot_observations WHERE pool_id=?1",
                [pool.to_string()],
                |r| Ok((
                    r.get::<_, [u8; 32]>(0)?,
                    r.get::<_, [u8; 32]>(1)?,
                    r.get::<_, [u8; 32]>(2)?,
                    r.get::<_, Option<String>>(3)?,
                    r.get::<_, u64>(4)?,
                )),
            ).optional()?;
            let Some((agent, host, rootfs, service, last_seen)) = row else {
                return Ok(None);
            };
            if authenticated_pool_key(tx, pool)? != agent {
                return Ok(None);
            }
            let service_id = service.as_deref().map(str::parse).transpose()?;
            let approved = fresh_test_pool(tx, pool)?.is_some_and(|b| {
                b.host_identity_sha256 == host
                    && b.agent_spki_sha256 == agent
                    && b.rootfs_sha256 == rootfs
                    && service_id.is_none_or(|s| s == b.service_id)
            });
            Ok(Some(FreshBootObservation {
                pool_id: pool,
                agent_spki_sha256: agent,
                host_identity_sha256: host,
                rootfs_sha256: rootfs,
                service_id,
                last_seen,
                approved,
            }))
        })
    }

    pub(crate) fn boot_binding_for_agent(
        &self,
        pool: Uuid,
        certificate: &str,
        spki: [u8; 32],
        query: FreshBootQuery,
    ) -> Result<FreshBootResponse> {
        self.tx(|tx| {
            check_agent(tx, pool, certificate, spki)?;
            ensure!(
                query.pool_id == pool && query.agent_spki_sha256 == spki,
                "unrelated Agent query"
            );
            let state = if let Some(id) = query.service_id
                && super::fresh_vm::released(tx, &query, id)?
            {
                FreshBootState::Released(id)
            } else if let Some(binding) = fresh_test_pool(tx, pool)?
                && query.service_id.is_none_or(|id| id == binding.service_id)
                && binding.host_identity_sha256 == query.host_identity_sha256
            {
                FreshBootState::Bound(binding)
            } else {
                FreshBootState::Waiting
            };
            let response = FreshBootResponse {
                query: query.clone(),
                state,
            };
            ensure!(
                response.matches_query(&query, pool, spki),
                "unrelated boot scope"
            );
            // Record only the validated, non-secret identifiers. The returned
            // state has already been decided independently of this report.
            tx.execute(
                "INSERT INTO fresh_boot_observations
                 (pool_id,agent_spki_sha256,host_identity_sha256,rootfs_sha256,service_id,last_seen)
                 VALUES (?1,?2,?3,?4,?5,?6) ON CONFLICT(pool_id) DO UPDATE SET
                 agent_spki_sha256=excluded.agent_spki_sha256,host_identity_sha256=excluded.host_identity_sha256,
                 rootfs_sha256=excluded.rootfs_sha256,service_id=excluded.service_id,last_seen=excluded.last_seen",
                params![
                    pool.to_string(),
                    spki.as_slice(),
                    query.host_identity_sha256.as_slice(),
                    query.rootfs_sha256.as_slice(),
                    query.service_id.map(|s| s.to_string()),
                    super::now(),
                ],
            )?;
            Ok(response)
        })
    }

    /// Fence the exact approved generation without reviving any older one.
    pub fn revoke_direct_test_deployment(&self, service: Uuid, digest: [u8; 32]) -> Result<()> {
        self.placement_tx(|tx| {
            ensure!(tx.execute(
                "UPDATE direct_deployment_approvals SET state='revoked' WHERE service_id=?1 AND digest=?2",
                params![service.to_string(), digest.as_slice()],
            )? == 1, "unknown direct deployment approval");
            Ok(())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::super::fresh_vm::report_ready;
    use super::*;
    use crate::protocol::{
        Action, Artifact, Backend, Capacity, Deployment, Package, Poll, Report, Resources,
    };
    use crate::store::{
        apply_report, begin_operation, insert_service, load_operation, now, save_operation,
        save_service,
    };
    use actr_protocol::verifier::{
        compute::execution::Deployment as ComputeDeployment, hash_bytes,
    };
    use asp_protocol::authorization::FreshBootBinding;
    use asp_protocol::local::Release;
    use base64::{Engine, engine::general_purpose::STANDARD};
    use ed25519_dalek::SigningKey;

    fn fixture() -> Result<(tempfile::TempDir, Store, DirectDeploymentApproval)> {
        let directory = tempfile::tempdir()?;
        let store = Store::open(&directory.path().join("store.db"))?;
        let pool = Uuid::new_v4();
        let resources = Resources::for_profile("actr.container/1");
        let capacity = Capacity {
            backend: Backend::Vm,
            architecture: "x86_64".into(),
            cpu_millis: resources.cpu_millis,
            memory_bytes: resources.memory_bytes,
            storage_bytes: resources.storage_bytes,
            profiles: vec!["actr.container/1".into()],
            storage_class: None,
            kubernetes: None,
        };
        let archive = [7; 32];
        let publisher = SigningKey::from_bytes(&[15; 32]).verifying_key().to_bytes();
        let service = store.placement_tx(|tx| {
            tx.execute("INSERT INTO pools (id,name,certificate_hash,enabled,capacity,last_seen) VALUES (?1,'Test pool','certificate',1,?2,?3)",
                params![pool.to_string(), serde_json::to_string(&capacity)?, now()])?;
            let package = Package {
                name: "Service".into(), profile: "actr.container/1".into(), front: None, publisher_id: None,
                service: Artifact { sha256: hex::encode(archive), actor_type: "test.example/service@1.0.0".into(),
                    public_key: STANDARD.encode(publisher), key_id: actr_pack::compute_key_id(&publisher) },
            };
            let mut service = insert_service(tx, package.clone(), "Service".into())?;
            let deployment: Deployment = serde_json::from_value(serde_json::json!({
                "package": package, "package_ref":"backend", "realm":"app-1@test.example",
                "issuer":"https://test.example/issuer", "signaling":"wss://test.example/signal",
                "ice_urls":[], "service_href":"https://test.example/service.actr", "open_join":false,
                "generate_peer_acl":true,
                "profile_sequence":1, "realm_profile":"approved fixture profile",
                "cpu_millis":resources.cpu_millis, "memory_bytes":resources.memory_bytes,
                "storage_bytes":resources.storage_bytes,
            }))?;
            service.deployment = Some(deployment.clone());
            service.pool_id = Some(pool);
            service.realm = Some(deployment.realm.clone());
            service.state = "stopped".into();
            save_service(tx, &service)?;
            Ok(service.id)
        })?;
        let poll = Poll {
            capacity,
            reports: vec![],
            observations: vec![],
            busy: true,
            managed_service_invite_v1: false,
            ready_boot: None,
            fresh_asp_deployment_v1: false,
        };
        store.record_poll(pool, "certificate", Some([3; 32]), &poll)?;
        let mut deployment = ComputeDeployment {
            package_ref: "backend".into(),
            realm: "app-1@test.example".into(),
            service,
            pool,
            release: [4; 32],
            profile: hash_bytes(b"approved fixture profile"),
            profile_sequence: 1,
            archive,
            manifest: [5; 32],
            model: [6; 32],
            guest: [8; 32],
            reference: [9; 32],
            hardware_profile: [10; 32],
            inventory: [11; 32],
            device: [12; 32],
            launcher: SigningKey::from_bytes(&[13; 32]).verifying_key().to_bytes(),
            verifier: SigningKey::from_bytes(&[14; 32]).verifying_key().to_bytes(),
            generation: 1,
        };
        let release = Release {
            audience: "test.example".into(),
            pool_id: pool,
            service_id: service,
            package_ref: deployment.package_ref.clone(),
            issued_ms: 1,
            generation: deployment.generation,
            policy: actr_protocol::verifier::compute::POLICY_VERSION.into(),
            public_only: true,
            guest_log: false,
            package: store.service(service)?.package,
            size: 1 << 20,
            resources,
            manifest_sha256: hex::encode(deployment.manifest),
            oci_sha256: hex::encode([18; 32]),
            rpc_sha256: hex::encode([19; 32]),
            model_sha256: hex::encode(deployment.model),
            hardware_profile_sha256: hex::encode(deployment.hardware_profile),
        };
        deployment.release = release.digest()?;
        let boot = FreshBootBinding {
            pool_id: pool,
            service_id: service,
            agent_spki_sha256: [3; 32],
            host_identity_sha256: [2; 32],
            rootfs_sha256: [1; 32],
        };
        store.register_fresh_test_pool(&boot)?;
        Ok((
            directory,
            store,
            DirectDeploymentApproval {
                boot,
                deployment,
                release,
            },
        ))
    }

    fn claim(store: &Store, service: Uuid) -> Result<Task> {
        store.placement_tx(|tx| {
            let mut service = load_service(tx, service)?;
            let mut operation = begin_operation(tx, &mut service, Action::Start)?;
            operation.claimed = true;
            operation.phase = Phase::Running;
            save_operation(tx, &operation)?;
            Ok(Task {
                operation_id: operation.id,
                pool_id: service.pool_id.unwrap(),
                service_id: service.id,
                revision: operation.revision,
                action: Action::Start,
                deployment: service.deployment.unwrap(),
                realm_client: None,
                agent_redeems_invite: false,
            })
        })
    }

    fn stop(store: &Store, service: Uuid) -> Result<()> {
        store.placement_tx(|tx| {
            let mut service = load_service(tx, service)?;
            let mut operation = begin_operation(tx, &mut service, Action::Stop)?;
            operation.phase = Phase::Succeeded;
            save_operation(tx, &operation)?;
            service.state = "stopped".into();
            save_service(tx, &service)
        })
    }

    #[test]
    fn boot_observations_never_grant_admission_or_persist_a_nonce() -> Result<()> {
        let (_dir, store, _, approval) = provisioned_fixture()?;
        let b = &approval.boot;
        let query = FreshBootQuery {
            pool_id: b.pool_id,
            agent_spki_sha256: b.agent_spki_sha256,
            service_id: None,
            host_identity_sha256: b.host_identity_sha256,
            rootfs_sha256: b.rootfs_sha256,
            nonce: [99; 32],
        };
        let read = |q: FreshBootQuery| {
            store.boot_binding_for_agent(b.pool_id, "certificate", b.agent_spki_sha256, q)
        };
        assert!(store.fresh_boot_observation(b.pool_id)?.is_none());
        assert!(
            read(FreshBootQuery {
                nonce: [0; 32],
                ..query.clone()
            })
            .is_err()
        );
        assert!(store.fresh_boot_observation(b.pool_id)?.is_none());
        assert_eq!(read(query.clone())?.state, FreshBootState::Waiting);
        let observation = store.fresh_boot_observation(b.pool_id)?.unwrap();
        assert_eq!(observation.host_identity_sha256, b.host_identity_sha256);
        assert!(!observation.approved);
        assert!(serde_json::to_value(observation)?.get("nonce").is_none());
        assert_eq!(read(query.clone())?.state, FreshBootState::Waiting);
        store.register_fresh_test_pool(b)?;
        assert!(store.fresh_boot_observation(b.pool_id)?.unwrap().approved);
        assert_eq!(read(query.clone())?.state, FreshBootState::Bound(b.clone()));
        assert_eq!(
            read(FreshBootQuery {
                host_identity_sha256: [98; 32],
                ..query
            })?
            .state,
            FreshBootState::Waiting
        );
        assert!(!store.fresh_boot_observation(b.pool_id)?.unwrap().approved);
        Ok(())
    }

    #[test]
    fn package_delivery_requires_the_live_claim_before_and_after_the_console_call() -> Result<()> {
        let (_dir, store, operation, approval) = provisioned_fixture()?;
        let pool = approval.boot.pool_id;
        let query = DirectDeploymentQuery {
            service_id: approval.boot.service_id,
            operation_id: operation.id,
            revision: operation.revision,
            nonce: [17; 32],
        };
        let lookup = |q: &DirectDeploymentQuery| {
            store.package_approval_for_agent(
                pool,
                "certificate",
                approval.boot.agent_spki_sha256,
                q,
            )
        };
        assert!(lookup(&query).is_err());
        store.record_approval(&approval, None)?;
        report_ready(&store, &approval.boot)?;
        assert!(lookup(&query).is_err());
        let task = store
            .poll_with_grants(
                pool,
                "certificate",
                false,
                true,
                None,
                |_| unreachable!(),
                |_| Ok(()),
            )?
            .unwrap()
            .task;
        assert_eq!(lookup(&query)?, approval);
        assert!(
            lookup(&DirectDeploymentQuery {
                revision: 2,
                ..query.clone()
            })
            .is_err()
        );
        assert!(
            lookup(&DirectDeploymentQuery {
                operation_id: Uuid::new_v4(),
                ..query.clone()
            })
            .is_err()
        );
        assert!(
            store
                .package_approval_for_agent(
                    pool,
                    "different",
                    approval.boot.agent_spki_sha256,
                    &query
                )
                .is_err()
        );
        assert!(
            store
                .package_approval_for_agent(pool, "certificate", [41; 32], &query)
                .is_err()
        );
        store.tx(|tx| super::super::fresh_vm::withdraw(tx, pool))?;
        assert!(lookup(&query).is_err());
        report_ready(&store, &approval.boot)?;
        assert_eq!(lookup(&query)?, approval);
        store.tx(|tx| {
            apply_report(
                tx,
                pool,
                &Report {
                    operation_id: query.operation_id,
                    service_id: query.service_id,
                    revision: query.revision,
                    phase: Phase::Succeeded,
                    actr_id: Some(format!("a1.{}", task.deployment.realm)),
                    detail: "started".into(),
                },
            )
        })?;
        assert!(store.current_direct_test_deployment(&task).is_ok());
        assert!(lookup(&query).is_err());
        Ok(())
    }

    #[test]
    fn legacy_pool_ids_remain_reserved_without_reusing_their_approvals() -> Result<()> {
        let db = Connection::open_in_memory()?;
        db.execute_batch("CREATE TABLE pools (id TEXT PRIMARY KEY);
            CREATE TABLE services (id TEXT PRIMARY KEY);
            CREATE TABLE fresh_test_pools(pool_id TEXT, partition_uuid TEXT NOT NULL, boot_identity BLOB);")?;
        let id = Uuid::new_v4();
        db.execute("INSERT INTO pools VALUES(?1)", [id.to_string()])?;
        db.execute(
            "INSERT INTO fresh_test_pools VALUES(?1,'old',?2)",
            params![id.to_string(), [1u8; 32].as_slice()],
        )?;
        ensure_schema(&db)?;
        ensure_schema(&db)?;
        assert!(fresh_test_pool(&db, id).is_err());
        assert!(fresh_test_pool(&db, Uuid::new_v4())?.is_none());
        Ok(())
    }

    #[test]
    fn reserved_legacy_pool_stays_visible_but_unavailable() -> Result<()> {
        let (_dir, store, approval) = fixture()?;
        let id = approval.boot.pool_id;
        store.tx(|tx| {
            tx.execute("UPDATE pools SET fresh_asp=1", [])?;
            tx.execute(
                "INSERT OR REPLACE INTO fresh_test_boots VALUES(?1,?2,'{}')",
                params![id.to_string(), [1u8; 32].as_slice()],
            )?;
            assert!(fresh_test_pool(tx, id).is_err());
            Ok(())
        })?;
        let pool = store.pools()?.remove(0);
        assert_eq!(pool.id, id);
        assert!(pool.fresh_asp && pool.online && !pool.ready_for_tasks);
        assert_eq!(pool.assigned_service_id, None);
        Ok(())
    }

    #[test]
    fn fresh_placement_requires_the_current_pool_profile_and_budget() -> Result<()> {
        let (_dir, store, approval) = fixture()?;
        let pool = approval.boot.pool_id;
        let mut capacity = store.pools()?.remove(0).capacity;
        let requested = approval.release.resources;
        report_ready(&store, &approval.boot)?;
        store.tx(|tx| {
            tx.execute("DELETE FROM fresh_test_boots", [])?;
            tx.execute("DELETE FROM services", [])?;
            Ok(())
        })?;
        let place = |capacity: &Capacity| {
            store.tx(|tx| {
                tx.execute(
                    "UPDATE pools SET capacity=?1",
                    [serde_json::to_string(capacity)?],
                )?;
                Ok(())
            })?;
            store.prepare(
                approval.release.package.clone(),
                "New".into(),
                pool,
                requested,
                "new",
                "new",
            )
        };
        for smaller in [
            Capacity {
                cpu_millis: requested.cpu_millis - 1,
                ..capacity.clone()
            },
            Capacity {
                memory_bytes: requested.memory_bytes - 1,
                ..capacity.clone()
            },
            Capacity {
                storage_bytes: requested.storage_bytes - 1,
                ..capacity.clone()
            },
        ] {
            assert!(
                place(&smaller)
                    .err()
                    .unwrap()
                    .to_string()
                    .contains("capacity shortfall")
            );
        }
        let profiles = std::mem::take(&mut capacity.profiles);
        assert!(
            place(&capacity)
                .err()
                .unwrap()
                .to_string()
                .contains("Workload Profile")
        );
        capacity.profiles = profiles;
        assert_eq!(place(&capacity)?.pool_id, Some(pool));
        Ok(())
    }

    #[test]
    fn reapproval_and_dispatch_keep_the_original_resources_after_a_budget_cut() -> Result<()> {
        for action in [Action::Start, Action::Restart] {
            let (_dir, store, mut approval) = fixture()?;
            let id = approval.boot.service_id;
            let pool = approval.boot.pool_id;
            credentials(&store, id)?;
            store.record_approval(&approval, None)?;
            let mut capacity = store.pools()?.remove(0).capacity;
            capacity.cpu_millis = 1;
            capacity.memory_bytes = 1;
            capacity.storage_bytes = 0;
            store.record_poll(
                pool,
                "certificate",
                Some(approval.boot.agent_spki_sha256),
                &Poll {
                    capacity,
                    reports: vec![],
                    observations: vec![],
                    busy: true,
                    fresh_asp_deployment_v1: true,
                    managed_service_invite_v1: true,
                    ready_boot: None,
                },
            )?;
            approval.boot.host_identity_sha256 = [92; 32];
            approval.release.generation += 1;
            approval.deployment.generation += 1;
            approval.deployment.release = approval.release.digest()?;
            store.record_approval(&approval, None)?;
            assert!(store.action(id, action, "before-broker").is_err());
            assert_eq!(store.service(id)?.state, "stopped");
            report_ready(&store, &approval.boot)?;
            let start = store.action(id, action, "ready")?;
            let task = store
                .poll_with_grants(
                    pool,
                    "certificate",
                    true,
                    true,
                    None,
                    |_| unreachable!(),
                    |_| Ok(()),
                )?
                .unwrap()
                .task;
            assert_eq!(task.operation_id, start.id);
            assert_eq!(
                Resources::from_deployment(&task.deployment),
                approval.release.resources
            );
            assert_eq!(store.current_direct_test_deployment(&task)?, approval);
        }
        Ok(())
    }

    #[test]
    fn trusted_deployment_advances_boot_atomically_without_a_mount_approval() -> Result<()> {
        let (_dir, store, mut approval) = fixture()?;
        let previous = approval.clone();
        store.record_approval(&approval, None)?;
        approval.boot.host_identity_sha256 = [66; 32];
        assert!(store.record_approval(&approval, None).is_err());
        store.require_current_direct_test_approval(&previous)?;
        approval.release.generation += 1;
        approval.deployment.generation += 1;
        approval.deployment.release = approval.release.digest()?;
        store.record_approval(&approval, None)?;
        assert!(
            store
                .require_current_direct_test_approval(&previous)
                .is_err()
        );
        let mut query = FreshBootQuery {
            pool_id: approval.boot.pool_id,
            agent_spki_sha256: approval.boot.agent_spki_sha256,
            service_id: None,
            host_identity_sha256: approval.boot.host_identity_sha256,
            rootfs_sha256: approval.boot.rootfs_sha256,
            nonce: [9; 32],
        };
        let read = |q| {
            store.boot_binding_for_agent(
                approval.boot.pool_id,
                "certificate",
                approval.boot.agent_spki_sha256,
                q,
            )
        };
        assert_eq!(
            read(query.clone())?.state,
            FreshBootState::Bound(approval.boot.clone())
        );
        query.host_identity_sha256 = previous.boot.host_identity_sha256;
        assert_eq!(read(query.clone())?.state, FreshBootState::Waiting);
        query.nonce = [0; 32];
        assert!(read(query).is_err());
        assert!(store.record_approval(&previous, None).is_err());
        store.require_current_direct_test_approval(&approval)?;
        Ok(())
    }

    fn credentials(store: &Store, service: Uuid) -> Result<()> {
        store.tx(|tx| {
            tx.execute(
                "INSERT INTO service_credentials(service_id,key_seed) VALUES (?1,NULL)",
                [service.to_string()],
            )?;
            Ok(())
        })
    }

    #[test]
    fn readiness_tracks_authenticated_boot_even_during_busy_heartbeats() -> Result<()> {
        let (_dir, store, approval) = fixture()?;
        let boot = &approval.boot;
        let mut poll = Poll {
            capacity: store.pools()?.remove(0).capacity,
            reports: vec![],
            observations: vec![],
            busy: true,
            managed_service_invite_v1: true,
            fresh_asp_deployment_v1: true,
            ready_boot: Some(asp_protocol::ReadyBoot {
                service_id: boot.service_id,
                host_identity_sha256: boot.host_identity_sha256,
            }),
        };
        let observe = |cert, key, report: &Poll| {
            store.record_poll(boot.pool_id, cert, Some(key), report)?;
            Ok::<_, anyhow::Error>(store.pools()?[0].ready_for_tasks)
        };
        assert!(observe("certificate", boot.agent_spki_sha256, &poll)?);
        assert!(!observe("certificate", [99; 32], &poll)?);
        assert!(observe("certificate", boot.agent_spki_sha256, &poll)?);
        let ready = poll.ready_boot.take();
        assert!(!observe("certificate", boot.agent_spki_sha256, &poll)?);
        poll.ready_boot = ready;
        assert!(observe("certificate", boot.agent_spki_sha256, &poll)?);
        store.tx(|tx| {
            tx.execute(
                "INSERT INTO pool_certificate_renewals VALUES(?1,'csr','new','enrollment')",
                [boot.pool_id.to_string()],
            )?;
            Ok(())
        })?;
        poll.ready_boot = None;
        assert!(!observe("new", boot.agent_spki_sha256, &poll)?);
        poll.ready_boot = ready;
        assert!(observe("certificate", boot.agent_spki_sha256, &poll).is_err());
        assert!(!store.pools()?[0].ready_for_tasks);
        assert!(observe("new", boot.agent_spki_sha256, &poll)?);
        poll.fresh_asp_deployment_v1 = false;
        assert!(!observe("new", boot.agent_spki_sha256, &poll)?);
        assert!(store.pools()?[0].fresh_asp);
        Ok(())
    }

    #[test]
    fn reboot_does_not_queue_a_start_while_the_broker_is_down() -> Result<()> {
        let (_dir, store, approval) = fixture()?;
        let service = approval.boot.service_id;
        credentials(&store, service)?;
        store.record_approval(&approval, None)?;
        let before = store.service(service)?.revision;
        assert!(!store.pools()?[0].ready_for_tasks);
        for action in [Action::Start, Action::Restart] {
            assert!(
                store
                    .action(service, action, "too-early")
                    .err()
                    .unwrap()
                    .to_string()
                    .contains("Broker")
            );
            assert_eq!(store.service(service)?.state, "stopped");
            assert_eq!(store.service(service)?.revision, before);
        }
        let mut next = approval.boot.clone();
        next.host_identity_sha256 = [52; 32];
        store.rebind_fresh_test_pool(approval.boot.host_identity_sha256, &next)?;
        report_ready(&store, &approval.boot)?;
        assert!(!store.pools()?[0].ready_for_tasks);
        report_ready(&store, &next)?;
        assert!(store.pools()?[0].ready_for_tasks);
        Ok(())
    }

    #[test]
    fn lost_boot_cancels_only_an_unclaimed_start_from_stopped() -> Result<()> {
        for action in [Action::Start, Action::Restart] {
            let (_dir, store, approval) = fixture()?;
            let service = approval.boot.service_id;
            credentials(&store, service)?;
            store.record_approval(&approval, None)?;
            report_ready(&store, &approval.boot)?;
            let op = store.action(service, action, "race")?;
            let mut next = approval.clone();
            next.boot.host_identity_sha256 = [74; 32];
            // A stale generation must roll back cancellation and readiness together.
            assert!(store.record_approval(&next, None).is_err());
            assert_eq!(store.service(service)?.state, "pending");
            assert_eq!(store.operation(op.id)?.phase, op.phase);
            assert!(store.pools()?[0].ready_for_tasks);
            next.release.generation += 1;
            next.deployment.generation += 1;
            next.deployment.release = next.release.digest()?;
            store.record_approval(&next, None)?;
            store.require_current_direct_test_approval(&next)?;
            assert_eq!(store.operation(op.id)?.phase, Phase::Canceled);
            assert_eq!(store.service(service)?.state, "stopped");
            assert!(!store.pools()?[0].ready_for_tasks);
        }
        Ok(())
    }

    #[test]
    fn exclusive_placement_survives_stop_and_releases_only_after_confirmed_delete() -> Result<()> {
        let (_dir, store, approval) = fixture()?;
        let binding = &approval.boot;
        let pool = binding.pool_id;
        let service = binding.service_id;
        let other=store.placement_tx(|tx| {
            tx.execute("UPDATE pools SET capacity=json_set(capacity,'$.cpu_millis',32000,'$.memory_bytes',68719476736,'$.storage_bytes',68719476736)",[])?;
            Ok(insert_service(tx,approval.release.package.clone(),"Other".into())?.id)
        })?;
        credentials(&store, service)?;
        store.record_approval(&approval, None)?;
        report_ready(&store, binding)?;
        let place =
            || store.place_prepared(other, pool, Resources::for_profile("actr.container/1"));
        assert!(
            place()
                .err()
                .unwrap()
                .to_string()
                .contains("another Service")
        );
        assert!(store.service(other)?.pool_id.is_none());
        assert_eq!(store.pools()?[0].assigned_service_id, Some(service));
        let complete = |action, key| -> Result<()> {
            let op = store.action(service, action, key)?;
            let task = store
                .poll_with_grants(
                    pool,
                    "certificate",
                    true,
                    true,
                    None,
                    |_| unreachable!(),
                    |_| Ok(()),
                )?
                .unwrap()
                .task;
            assert_eq!(task.operation_id, op.id);
            store.tx(|tx| {
                apply_report(
                    tx,
                    pool,
                    &Report {
                        operation_id: op.id,
                        service_id: service,
                        revision: op.revision,
                        phase: Phase::Succeeded,
                        actr_id: None,
                        detail: "done".into(),
                    },
                )
            })
        };
        complete(Action::Stop, "stop")?;
        assert!(place().is_err());
        let query = FreshBootQuery {
            pool_id: pool,
            agent_spki_sha256: binding.agent_spki_sha256,
            service_id: Some(service),
            rootfs_sha256: binding.rootfs_sha256,
            host_identity_sha256: binding.host_identity_sha256,
            nonce: [31; 32],
        };
        let read = |q: &FreshBootQuery| {
            store.boot_binding_for_agent(pool, "certificate", binding.agent_spki_sha256, q.clone())
        };
        assert_eq!(read(&query)?.state, FreshBootState::Bound(binding.clone()));
        complete(Action::Delete, "delete")?;
        assert!(place().is_err());
        let retiring = store.pending_retirement()?.pop().unwrap().1;
        store.tx(|tx|{
            tx.execute("INSERT INTO accelerator_leases(pool_id,slot,operation_id,instance_id,owner,issued_ms,observed_ms,state)
                VALUES(?1,0,?2,?3,'{}',1,1,'quarantined')",params![pool.to_string(),retiring.id.to_string(),Uuid::new_v4().to_string()])?;
            Ok(())
        })?;
        assert!(store.retired(retiring.clone()).is_err());
        assert!(place().is_err());
        store.tx(|tx| {
            tx.execute("UPDATE accelerator_leases SET state='released'", [])?;
            Ok(())
        })?;
        store.retired(retiring)?;
        let released = read(&query)?;
        assert_eq!(released.state, FreshBootState::Released(service));
        assert_eq!(
            serde_json::to_value(&released)?["state"],
            serde_json::json!({"released": service})
        );
        assert!(released.matches_query(&query, pool, binding.agent_spki_sha256));
        let mut stale = query.clone();
        stale.nonce = [5; 32];
        assert!(!released.matches_query(&stale, pool, binding.agent_spki_sha256));
        assert!(
            store
                .boot_binding_for_agent(pool, "other", binding.agent_spki_sha256, query.clone())
                .is_err()
        );
        for wrong in [
            FreshBootQuery {
                pool_id: Uuid::new_v4(),
                ..query.clone()
            },
            FreshBootQuery {
                rootfs_sha256: [88; 32],
                ..query.clone()
            },
            FreshBootQuery {
                agent_spki_sha256: [29; 32],
                ..query.clone()
            },
        ] {
            assert!(read(&wrong).is_err());
        }
        assert!(store.pools()?[0].fresh_asp);
        assert!(store.register_fresh_test_pool(binding).is_err());
        assert!(
            store
                .require_current_direct_test_approval(&approval)
                .is_err()
        );
        assert!(!store.pools()?[0].ready_for_tasks);
        assert_eq!(place()?.pool_id, Some(pool));
        let mut next = binding.clone();
        next.service_id = other;
        store.register_fresh_test_pool(&next)?;
        // The returning VM must finish A before it can discover B.
        assert_eq!(read(&query)?.state, FreshBootState::Released(service));
        let unrelated = FreshBootQuery {
            service_id: Some(Uuid::new_v4()),
            ..query.clone()
        };
        assert_eq!(read(&unrelated)?.state, FreshBootState::Waiting);
        let unassigned = FreshBootQuery {
            service_id: None,
            ..query
        };
        assert_eq!(
            read(&unassigned)?.state,
            FreshBootState::Bound(next.clone())
        );
        report_ready(&store, binding)?;
        assert!(!store.pools()?[0].ready_for_tasks);
        report_ready(&store, &next)?;
        assert!(store.pools()?[0].ready_for_tasks);
        Ok(())
    }

    #[test]
    fn fresh_pool_reserves_one_slot_before_the_first_boot_approval() -> Result<()> {
        let (_dir, store, approval) = fixture()?;
        let pool = approval.boot.pool_id;
        report_ready(&store, &approval.boot)?;
        store.tx(|tx| {
            tx.execute("DELETE FROM fresh_test_boots",[])?;
            tx.execute("UPDATE pools SET capacity=json_set(capacity,'$.cpu_millis',32000,'$.memory_bytes',68719476736,'$.storage_bytes',68719476736)",[])?;
            Ok(())
        })?;
        let b = store.prepare(
            approval.release.package.clone(),
            "Other".into(),
            pool,
            Resources::for_profile("actr.container/1"),
            "second",
            "second-fp",
        );
        assert!(b.err().unwrap().to_string().contains("another Service"));
        let mut other = approval.boot;
        other.service_id = Uuid::new_v4();
        assert!(store.register_fresh_test_pool(&other).is_err());
        Ok(())
    }

    #[test]
    fn fresh_reservations_recheck_ownership_and_ignore_expired_inline_leases() -> Result<()> {
        use crate::store::{ApplicationHold, ApplicationService};
        let (_dir, store, approval) = fixture()?;
        let pool = approval.boot.pool_id;
        let id = approval.boot.service_id;
        let operation = Uuid::new_v4();
        let other = store.tx(|tx| {
            tx.execute("DELETE FROM fresh_test_boots", [])?;
            let mut svc = load_service(tx, id)?;
            svc.deployment = None;
            svc.realm = None;
            svc.state = "available".into();
            save_service(tx, &svc)?;
            let mut old = insert_service(tx, svc.package, "Expired".into())?;
            old.pool_id = Some(pool);
            old.inline_operation = Some(Uuid::new_v4());
            old.lease_id = old.inline_operation;
            old.state = "application_reserved".into();
            old.lease_until = Some(1);
            save_service(tx, &old)?;
            Ok(old.id)
        })?;
        let selected = [ApplicationService {
            id,
            artifact: approval.release.package.service,
            dependencies: Default::default(),
        }];
        let reserve =
            || store.reserve_application(operation, &selected, ApplicationHold::Reservation);
        reserve()?;
        reserve()?;
        assert_eq!(store.pools()?[0].assigned_service_id, Some(id));
        store.tx(|tx| {
            tx.execute(
                "UPDATE services SET document=json_set(document,'$.lease_until',?1) WHERE id=?2",
                params![now() + 90, other.to_string()],
            )?;
            Ok(())
        })?;
        assert!(
            reserve()
                .unwrap_err()
                .to_string()
                .contains("another Service")
        );
        Ok(())
    }

    #[test]
    fn rebind_requires_a_drained_pool_and_fresh_approval() -> Result<()> {
        let (dir, store, mut approval) = fixture()?;
        store.record_approval(&approval, None)?;
        let old = approval.boot.clone();
        let mut new = old.clone();
        new.host_identity_sha256 = [42; 32];
        assert!(store.register_fresh_test_pool(&new).is_err());
        for changed in [
            FreshBootBinding {
                service_id: Uuid::new_v4(),
                ..new.clone()
            },
            FreshBootBinding {
                rootfs_sha256: [12; 32],
                ..new.clone()
            },
            FreshBootBinding {
                agent_spki_sha256: [11; 32],
                ..new.clone()
            },
        ] {
            assert!(
                store
                    .rebind_fresh_test_pool(old.host_identity_sha256, &changed)
                    .is_err()
            );
        }
        let task = claim(&store, old.service_id)?;
        assert!(
            store
                .rebind_fresh_test_pool(old.host_identity_sha256, &new)
                .is_err()
        );
        stop(&store, old.service_id)?;
        store.tx(|tx| {
            tx.execute("INSERT INTO accelerator_leases(pool_id,slot,operation_id,instance_id,owner,issued_ms,observed_ms,state)
                VALUES(?1,0,?2,?3,'{}',1,1,'quarantined')",
                params![old.pool_id.to_string(),task.operation_id.to_string(),Uuid::new_v4().to_string()])?;
            Ok(())
        })?;
        assert!(
            store
                .rebind_fresh_test_pool(old.host_identity_sha256, &new)
                .is_err()
        );
        store.tx(|tx| {
            tx.execute("UPDATE accelerator_leases SET state='released'", [])?;
            Ok(())
        })?;
        assert!(store.rebind_fresh_test_pool([0; 32], &new).is_err());
        store.rebind_fresh_test_pool(old.host_identity_sha256, &new)?;
        let store = Store::open(&dir.path().join("store.db"))?;
        store.rebind_fresh_test_pool(old.host_identity_sha256, &new)?;
        assert!(
            store
                .rebind_fresh_test_pool(new.host_identity_sha256, &old)
                .is_err()
        );
        assert!(
            store
                .require_current_direct_test_approval(&approval)
                .is_err()
        );
        assert!(store.record_approval(&approval, None).is_err());
        approval.boot = new;
        assert!(store.record_approval(&approval, None).is_err());
        approval.deployment.generation += 1;
        approval.release.generation = approval.deployment.generation;
        approval.deployment.release = approval.release.digest()?;
        store.record_approval(&approval, None)?;
        assert!(store.current_direct_test_deployment(&task).is_err());
        let fresh = claim(&store, old.service_id)?;
        assert_eq!(store.current_direct_test_deployment(&fresh)?, approval);
        Ok(())
    }

    #[test]
    fn direct_approval_is_current_only_for_the_bound_placement_and_operation() -> Result<()> {
        let (directory, store, approval) = fixture()?;
        let service = approval.boot.service_id;
        let unapproved = claim(&store, service)?;
        assert!(store.current_direct_test_deployment(&unapproved).is_err());
        stop(&store, service)?;
        let mut wrong = approval.clone();
        wrong.boot.agent_spki_sha256 = [2; 32];
        assert!(store.record_approval(&wrong, None).is_err());
        let legacy = asp_protocol::authorization::PoolAuthorization {
            sequence: 1,
            storage: "e30=".into(),
            workload: None,
            deployment: None,
        };
        assert!(
            store
                .publish_pool_authorization(approval.boot.pool_id, &legacy)
                .is_err()
        );
        store.record_approval(&approval, None)?;
        let task = claim(&store, service)?;
        let reader = Store::open_read_only(&directory.path().join("store.db"))?;
        assert_eq!(reader.current_direct_test_deployment(&task)?, approval);
        for stale in [
            Task {
                revision: task.revision + 1,
                ..task.clone()
            },
            Task {
                operation_id: Uuid::new_v4(),
                ..task.clone()
            },
            Task {
                action: Action::Restart,
                ..task.clone()
            },
        ] {
            assert!(reader.current_direct_test_deployment(&stale).is_err());
        }
        assert!(
            store
                .revoke_direct_test_deployment(task.service_id, [8; 32])
                .is_err()
        );
        store.revoke_direct_test_deployment(
            task.service_id,
            approval.digest().map_err(anyhow::Error::msg)?,
        )?;
        assert!(reader.current_direct_test_deployment(&task).is_err());
        assert!(store.record_approval(&approval, None).is_err());
        stop(&store, service)?;
        let mut replacement = approval;
        replacement.deployment.generation += 1;
        replacement.release.generation = replacement.deployment.generation;
        replacement.deployment.release = replacement.release.digest()?;
        let mut other_boot = replacement.clone();
        other_boot.boot.rootfs_sha256 = [99; 32];
        assert!(store.record_approval(&other_boot, None).is_err());
        store.record_approval(&replacement, None)?;
        assert!(reader.current_direct_test_deployment(&task).is_err());
        let next = claim(&store, service)?;
        assert_eq!(reader.current_direct_test_deployment(&next)?, replacement);
        Ok(())
    }

    fn provisioned_fixture() -> Result<(
        tempfile::TempDir,
        Store,
        crate::store::Operation,
        DirectDeploymentApproval,
    )> {
        let directory = tempfile::tempdir()?;
        let store = Store::open(&directory.path().join("store.db"))?;
        let pool = Uuid::new_v4();
        let resources = Resources::for_profile("actr.container/1");
        let capacity = Capacity {
            backend: Backend::Vm,
            architecture: "x86_64".into(),
            cpu_millis: resources.cpu_millis,
            memory_bytes: resources.memory_bytes,
            storage_bytes: resources.storage_bytes,
            profiles: vec!["actr.container/1".into()],
            storage_class: None,
            kubernetes: None,
        };
        let archive = [7; 32];
        let publisher = SigningKey::from_bytes(&[15; 32]).verifying_key().to_bytes();
        let service_artifact = Artifact {
            sha256: hex::encode(archive),
            actor_type: "test.example/service@1.0.0".into(),
            public_key: STANDARD.encode(publisher),
            key_id: actr_pack::compute_key_id(&publisher),
        };
        let package = Package {
            name: "Service".into(),
            profile: "actr.container/1".into(),
            front: None,
            service: service_artifact,
            publisher_id: None,
        };
        store.placement_tx(|tx| {
            tx.execute(
                "INSERT INTO pools (id,name,certificate_hash,enabled,capacity,last_seen) VALUES (?1,'Test pool','certificate',1,?2,?3)",
                params![pool.to_string(), serde_json::to_string(&capacity)?, now()],
            )?;
            Ok(())
        })?;
        let service = store.prepare(
            package.clone(),
            "Service".into(),
            pool,
            resources,
            "prepare",
            "prepare-fp",
        )?;
        let _reservation = store.reserve(service.id, pool)?;
        let operation = store.placement_tx(|tx| {
            let mut service = load_service(tx, service.id)?;
            service.realm = Some(format!("init-{}@test.example", service.id.simple()));
            super::super::schedule_initialization(tx, &mut service, Uuid::new_v4(), false)
        })?;
        let realm = store.service(service.id)?.realm.unwrap();
        let assignment = Deployment {
            package: package.clone(),
            realm: realm.clone(),
            issuer: "https://test.example/issuer".into(),
            signaling: "wss://test.example/signal".into(),
            ice_urls: vec![],
            pool_package_file: None,
            service_href: "https://test.example/service.actr".into(),
            package_ref: Some("backend".into()),
            dependencies: Default::default(),
            public_https: Default::default(),
            streaming_https: Default::default(),
            http_terminals: Default::default(),
            workload_config: Default::default(),
            generate_peer_acl: true,
            open_join: false,
            profile_sequence: 1,
            realm_profile: Some("approved fixture profile".into()),
            cpu_millis: resources.cpu_millis,
            memory_bytes: resources.memory_bytes,
            storage_bytes: resources.storage_bytes,
        };
        store.provisioned(operation.clone(), assignment, None)?;
        store.record_poll(
            pool,
            "certificate",
            Some([3; 32]),
            &Poll {
                capacity,
                reports: vec![],
                observations: vec![],
                busy: true,
                managed_service_invite_v1: false,
                ready_boot: None,
                fresh_asp_deployment_v1: true,
            },
        )?;
        let mut deployment = ComputeDeployment {
            package_ref: "backend".into(),
            realm,
            service: service.id,
            pool,
            release: [4; 32],
            profile: hash_bytes(b"approved fixture profile"),
            profile_sequence: 1,
            archive,
            manifest: [5; 32],
            model: [6; 32],
            guest: [8; 32],
            reference: [9; 32],
            hardware_profile: [10; 32],
            inventory: [11; 32],
            device: [12; 32],
            launcher: SigningKey::from_bytes(&[13; 32]).verifying_key().to_bytes(),
            verifier: SigningKey::from_bytes(&[14; 32]).verifying_key().to_bytes(),
            generation: 1,
        };
        let release = Release {
            audience: "test.example".into(),
            pool_id: pool,
            service_id: service.id,
            package_ref: deployment.package_ref.clone(),
            issued_ms: 1,
            generation: deployment.generation,
            policy: actr_protocol::verifier::compute::POLICY_VERSION.into(),
            public_only: true,
            guest_log: false,
            package,
            size: 1 << 20,
            resources,
            manifest_sha256: hex::encode(deployment.manifest),
            oci_sha256: hex::encode([18; 32]),
            rpc_sha256: hex::encode([19; 32]),
            model_sha256: hex::encode(deployment.model),
            hardware_profile_sha256: hex::encode(deployment.hardware_profile),
        };
        deployment.release = release.digest()?;
        let boot = FreshBootBinding {
            pool_id: pool,
            service_id: service.id,
            agent_spki_sha256: [3; 32],
            host_identity_sha256: [2; 32],
            rootfs_sha256: [1; 32],
        };
        Ok((
            directory,
            store,
            operation,
            DirectDeploymentApproval {
                boot,
                deployment,
                release,
            },
        ))
    }

    #[test]
    fn initial_approval_registers_the_appraised_boot_without_disk_metadata() -> Result<()> {
        let (_dir, store, _, approval) = provisioned_fixture()?;
        store.record_approval(&approval, None)?;
        store.require_current_direct_test_approval(&approval)?;
        let mut old = serde_json::to_value(&approval)?;
        old["boot"]["filesystem_uuid"] = serde_json::json!(Uuid::new_v4());
        assert!(serde_json::from_value::<DirectDeploymentApproval>(old).is_err());
        Ok(())
    }

    #[test]
    fn initial_provisioned_start_accepts_direct_approval_and_dispatches() -> Result<()> {
        let (_dir, store, operation, approval) = provisioned_fixture()?;
        let service_id = approval.boot.service_id;
        let pool = approval.boot.pool_id;
        let service = store.service(service_id)?;
        assert_eq!(service.state, "pending");
        assert_eq!(service.revision, 1);

        store.register_fresh_test_pool(&approval.boot)?;
        store.record_approval(&approval, None)?;
        report_ready(&store, &approval.boot)?;

        let delivered = store
            .poll_with_grants(
                pool,
                "certificate",
                false,
                true,
                None,
                |_| unreachable!(),
                |_| Ok(()),
            )?
            .context("expected approved initial Start task")?;
        assert_eq!(delivered.task.operation_id, operation.id);
        assert_eq!(delivered.direct_deployment, Some(approval.clone()));

        let mut replacement = approval;
        replacement.deployment.generation += 1;
        replacement.release.generation = replacement.deployment.generation;
        replacement.deployment.release = replacement.release.digest()?;
        assert!(
            store.record_approval(&replacement, None).is_err(),
            "claimed pending operation must reject approval changes"
        );

        let report = Report {
            operation_id: operation.id,
            service_id,
            revision: operation.revision,
            phase: Phase::Succeeded,
            actr_id: Some(format!("a1.{}", service.realm.unwrap())),
            detail: String::new(),
        };
        store.tx(|tx| apply_report(tx, pool, &report))?;
        assert_eq!(store.service(service_id)?.state, "running");
        assert!(
            store.record_approval(&replacement, None).is_err(),
            "running service must reject approval changes"
        );
        Ok(())
    }

    #[test]
    fn direct_capable_agent_waits_for_fresh_test_pool_registration() -> Result<()> {
        let (_dir, store, operation, approval) = provisioned_fixture()?;
        let pool = approval.boot.pool_id;

        let poll = || {
            store.poll_with_grants(
                pool,
                "certificate",
                false,
                true,
                None,
                |_| unreachable!(),
                |_| Ok(()),
            )
        };
        assert!(poll()?.is_none());
        let parked = store.operation(operation.id)?;
        assert_eq!(parked.phase, Phase::WaitingForAgent);
        assert_eq!(parked.detail, "Waiting for fresh test pool registration");
        assert!(!parked.claimed);

        // Repeated polling remains parked without claiming or rewriting detail.
        assert!(poll()?.is_none());
        let still_parked = store.operation(operation.id)?;
        assert_eq!(still_parked.phase, Phase::WaitingForAgent);
        assert_eq!(
            still_parked.detail,
            "Waiting for fresh test pool registration"
        );
        assert!(!still_parked.claimed);

        // Even once the pool is registered, an unapproved task waits for approval.
        store.register_fresh_test_pool(&approval.boot)?;
        report_ready(&store, &approval.boot)?;
        assert!(poll()?.is_none());
        let awaiting_approval = store.operation(operation.id)?;
        assert_eq!(awaiting_approval.phase, Phase::WaitingForAgent);
        assert_eq!(
            awaiting_approval.detail,
            "Waiting for direct deployment approval"
        );
        assert!(!awaiting_approval.claimed);

        store.record_approval(&approval, None)?;
        let delivered = poll()?.context("expected approved Start task")?;
        assert_eq!(delivered.direct_deployment, Some(approval));
        Ok(())
    }

    #[test]
    fn direct_capable_agent_never_claims_claimed_task_on_unregistered_pool() -> Result<()> {
        let (_dir, store, operation, approval) = provisioned_fixture()?;
        let pool = approval.boot.pool_id;
        store.tx(|tx| {
            let mut op = load_operation(tx, operation.id)?;
            op.claimed = true;
            op.phase = Phase::Running;
            op.detail = "already claimed".into();
            save_operation(tx, &op)
        })?;
        let delivered = store.poll_with_grants(
            pool,
            "certificate",
            false,
            true,
            None,
            |_| unreachable!(),
            |_| Ok(()),
        )?;
        assert!(delivered.is_none());
        let op = store.operation(operation.id)?;
        assert_eq!(op.detail, "already claimed");
        assert_eq!(op.phase, Phase::Running);
        Ok(())
    }

    #[test]
    fn drifted_direct_approval_parks_start_and_still_delivers_stop() -> Result<()> {
        let (_dir, store, start_op, approval) = provisioned_fixture()?;
        let pool = approval.boot.pool_id;
        let service_id = approval.boot.service_id;
        store.register_fresh_test_pool(&approval.boot)?;
        store.record_approval(&approval, None)?;

        report_ready(&store, &approval.boot)?;
        // Simulate recovery key rotation on the pool after approval was recorded so
        // `check_assignment` fails while `current_task_matches` remains true.
        store.tx(|tx| {
            tx.execute(
                "UPDATE pool_agent_keys SET spki_sha256=?1 WHERE pool_id=?2",
                params![[9u8; 32].as_slice(), pool.to_string()],
            )?;
            Ok(())
        })?;
        let delivered = store.poll_with_grants(
            pool,
            "certificate",
            false,
            true,
            None,
            |_| unreachable!(),
            |_| Ok(()),
        )?;
        assert!(delivered.is_none());
        let parked = store.operation(start_op.id)?;
        assert_eq!(parked.phase, Phase::WaitingForAgent);
        assert!(
            parked
                .detail
                .starts_with("Direct deployment approval check failed:"),
            "unexpected detail: {}",
            parked.detail
        );

        // Now queue Stop at revision 2 on the same pool and confirm poll succeeds and delivers Stop.
        let stop_id = Uuid::new_v4();
        let mut stop_op = start_op.clone();
        stop_op.id = stop_id;
        stop_op.action = Action::Stop;
        stop_op.revision = 2;
        stop_op.phase = Phase::Queued;
        stop_op.detail = "stop".into();
        stop_op.claimed = false;
        stop_op.needs_realm = false;
        stop_op.cancel_deployment = false;
        store.tx(|tx| {
            let raw_task: String = tx.query_row(
                "SELECT task FROM operations WHERE id=?1",
                [start_op.id.to_string()],
                |row| row.get(0),
            )?;
            let mut stop_task: Task = serde_json::from_str(&raw_task)?;
            stop_task.operation_id = stop_id;
            stop_task.action = Action::Stop;
            stop_task.revision = 2;
            let mut svc = load_service(tx, service_id)?;
            svc.revision = 2;
            save_service(tx, &svc)?;
            tx.execute(
                "INSERT INTO operations(id,service_id,document,task) VALUES(?1,?2,?3,?4)",
                params![
                    stop_id.to_string(),
                    service_id.to_string(),
                    serde_json::to_string(&stop_op)?,
                    serde_json::to_string(&stop_task)?,
                ],
            )?;
            Ok(())
        })?;
        let delivered_stop = store
            .poll_with_grants(
                pool,
                "certificate",
                false,
                true,
                None,
                |_| unreachable!(),
                |_| Ok(()),
            )?
            .context("expected Stop task despite drifted Start approval")?;
        assert_eq!(delivered_stop.task.action, Action::Stop);
        Ok(())
    }

    #[test]
    fn fresh_test_pool_rejects_legacy_and_prepositioned_state() -> Result<()> {
        let (_dir, store, _op, approval) = provisioned_fixture()?;
        let pool = approval.boot.pool_id;
        store.tx(|tx| {
            tx.execute(
                "INSERT INTO package_probes(pool,id,expires,request,result) VALUES(?1,?2,?3,'{}',NULL)",
                params![pool.to_string(), Uuid::new_v4().to_string(), super::super::now() + 3600],
            )?;
            Ok(())
        })?;
        assert!(store.register_fresh_test_pool(&approval.boot).is_err());

        store.tx(|tx| {
            tx.execute("DELETE FROM package_probes WHERE pool=?1", [pool.to_string()])?;
            tx.execute(
                "INSERT INTO pool_packages(pool,digest,item,filename,metadata) VALUES(?1,'ab','{}','f.actr','{}')",
                [pool.to_string()],
            )?;
            Ok(())
        })?;
        assert!(store.register_fresh_test_pool(&approval.boot).is_err());

        store.tx(|tx| {
            tx.execute(
                "DELETE FROM pool_packages WHERE pool=?1",
                [pool.to_string()],
            )?;
            Ok(())
        })?;
        store.register_fresh_test_pool(&approval.boot)?;
        assert!(
            store
                .begin_probe(
                    pool,
                    &crate::protocol::prepositioned::Inspection {
                        id: Uuid::new_v4(),
                        filename: "model.actr".into(),
                        publisher: "example.org".into(),
                        key: [0u8; 32],
                    },
                )
                .is_err()
        );
        Ok(())
    }
}
