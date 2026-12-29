pub mod accelerator;
mod approved_package;
pub(crate) mod authority;
pub mod boot_evidence;
mod direct_deployment;
mod fresh_vm;
pub use direct_deployment::{DirectDeploymentMetadata, FreshBootObservation};
pub mod discovery;
mod local_release;
pub(crate) mod prepositioned;
#[cfg(feature = "runtime-projection")]
pub mod runtime_projection;
pub(crate) use local_release::FixedState;

use std::{
    collections::BTreeMap,
    fs::OpenOptions,
    path::Path,
    sync::Mutex,
    time::{SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, Result, ensure};
use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{
    protocol::{
        Action, Artifact, Capacity, DeliveredTask, Deployment, Enrollment, InlineBindings, Package,
        Phase, Poll, Report, Resources, ServiceAdmission, Task, WorkloadHealth,
        WorkloadObservation,
    },
    publishers::{Publisher, PublisherSummary},
    workload_config::PreparedConfig,
};

const LEASE_SECONDS: u64 = 30 * 60;
const POOL_TIMEOUT_SECONDS: u64 = 90;
const WORKLOAD_HEALTH_TTL_SECONDS: u64 = 60;

#[derive(Debug)]
pub(crate) struct PlacementUnavailable(String);

impl std::fmt::Display for PlacementUnavailable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for PlacementUnavailable {}

#[cfg(test)]
pub(crate) fn test_issuance(
    pool_id: Uuid,
    certificate: &str,
    fingerprint: &str,
) -> (Enrollment, String) {
    (
        Enrollment {
            pool_id,
            certificate: certificate.into(),
            agent_ca_pem: "test issuer".into(),
        },
        fingerprint.into(),
    )
}

pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

pub fn is_transient_error(error: &anyhow::Error) -> bool {
    error.downcast_ref::<rusqlite::Error>().is_some()
        || error.downcast_ref::<std::io::Error>().is_some()
        || error.is::<InlineCapacityUnavailable>()
}

// A competing placement may have consumed an expired lease. Keep the saved
// creation retryable without changing rejection of invalid prepared Services.
#[derive(Debug)]
pub(crate) struct InlineCapacityUnavailable;

impl std::fmt::Display for InlineCapacityUnavailable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Inline Service capacity is temporarily unavailable")
    }
}

pub struct Store(
    Mutex<Connection>,
    Option<crate::workload_config::ConfigKey>,
    actr_protocol::managed_egress::ManagedHttpGrants,
);

#[derive(Serialize)]
pub struct Pool {
    pub id: Uuid,
    pub name: String,
    pub enabled: bool,
    pub online: bool,
    pub ready_for_tasks: bool,
    pub fresh_asp: bool,
    pub assigned_service_id: Option<Uuid>,
    pub capacity: Capacity,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct Service {
    pub id: Uuid,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    inline_operation: Option<Uuid>,
    pub name: String,
    pub package: Package,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    prepared_resources: Option<Resources>,
    pub state: String,
    pub pool_id: Option<Uuid>,
    pub lease_id: Option<Uuid>,
    pub lease_until: Option<u64>,
    #[serde(alias = "actor_id")]
    pub actr_id: Option<String>,
    pub realm: Option<String>,
    pub revision: u64,
    pub deployment: Option<Deployment>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) workload_config: Option<crate::workload_config::SealedConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dependency_detail: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    observed: Option<ObservedWorkload>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub application: Option<Application>,
}

#[derive(Clone, Serialize, Deserialize)]
struct ObservedWorkload {
    sample: WorkloadObservation,
    received_at: u64,
}

pub(crate) struct NewService {
    pub package: Package,
    pub pool: Uuid,
    pub resources: Resources,
    pub configuration: PreparedConfig,
}

impl Service {
    fn mark_deleted(&mut self) {
        self.workload_config = None;
        self.state = "deleted".into();
    }

    pub fn agent_redeems_invite(&self) -> bool {
        self.application
            .as_ref()
            .is_some_and(|app| app.agent_redeems_invite)
    }

    pub fn prepared_resources(&self) -> Resources {
        self.prepared_resources
            .unwrap_or_else(|| Resources::for_profile(&self.package.profile))
    }

    pub(crate) fn workload_health(&self, at: u64) -> (WorkloadHealth, Option<String>, Option<u64>) {
        if self.state == "running"
            && let Some(observed) = &self.observed
            && observed.sample.revision == self.revision
            && at
                .checked_sub(observed.received_at)
                .is_some_and(|age| age < WORKLOAD_HEALTH_TTL_SECONDS)
        {
            return (
                observed.sample.health,
                observed.sample.reason.clone(),
                Some(observed.received_at),
            );
        }
        (WorkloadHealth::Unknown, None, None)
    }

    pub fn resources(&self) -> Resources {
        self.deployment
            .as_ref()
            .map_or_else(|| self.prepared_resources(), Resources::from_deployment)
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub struct Application {
    #[serde(default)]
    pub signed_profile: Option<String>,
    #[serde(default)]
    pub generate_peer_acl: bool,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub dependencies: BTreeMap<String, Uuid>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub agent_redeems_invite: bool,
}

pub struct ApplicationService {
    pub id: Uuid,
    pub artifact: Artifact,
    pub dependencies: BTreeMap<String, Uuid>,
}

#[derive(Clone, Copy)]
pub(crate) enum ApplicationHold {
    Reservation,
    Binding,
    Dispatch,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct Operation {
    pub id: Uuid,
    pub service_id: Uuid,
    pub revision: u64,
    pub action: Action,
    pub phase: Phase,
    pub detail: String,
    pub needs_realm: bool,
    #[serde(default)]
    claimed: bool,
    #[serde(default)]
    cancel_deployment: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    from_stopped: bool,
}

type DependencyBindings = BTreeMap<String, actr_protocol::managed_egress::ManagedActrBinding>;

impl Store {
    /// Use the already initialized control-plane database from a secondary
    /// authority. The owning ASP process installs the schema and WAL settings.
    pub fn open_existing(path: &Path) -> Result<Self> {
        let connection =
            Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE)?;
        connection.busy_timeout(std::time::Duration::from_secs(5))?;
        connection.execute_batch("PRAGMA foreign_keys=ON;")?;
        Ok(Self(Mutex::new(connection), None, Default::default()))
    }

    /// Read current authenticated placement from a separate process without
    /// migrating the writer database or changing its journal configuration.
    pub fn open_read_only(path: &Path) -> Result<Self> {
        let connection =
            Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        connection.busy_timeout(std::time::Duration::from_secs(5))?;
        connection.execute_batch("PRAGMA query_only=ON;")?;
        Ok(Self(Mutex::new(connection), None, Default::default()))
    }

    pub fn open(path: &Path) -> Result<Self> {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        if let Some(parent) = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
        {
            std::fs::create_dir_all(parent)?;
            std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700))?;
        }
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .open(path)?;
        file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
        let connection = Connection::open(path)?;
        connection.execute_batch(
            "PRAGMA busy_timeout=5000;
             PRAGMA journal_mode=WAL;
             PRAGMA synchronous=FULL;
             PRAGMA foreign_keys=ON;
             CREATE TABLE IF NOT EXISTS invitations (
                 token_hash TEXT PRIMARY KEY, name TEXT NOT NULL, expires INTEGER NOT NULL,
                 csr TEXT, response TEXT
             );
             CREATE TABLE IF NOT EXISTS pools (
                 id TEXT PRIMARY KEY, name TEXT NOT NULL, certificate_hash TEXT NOT NULL UNIQUE,
                 enabled INTEGER NOT NULL DEFAULT 0, capacity TEXT NOT NULL, last_seen INTEGER NOT NULL
             );
             CREATE TABLE IF NOT EXISTS pool_agent_keys (
                 pool_id TEXT PRIMARY KEY REFERENCES pools(id),
                 certificate_hash TEXT NOT NULL,
                 spki_sha256 BLOB NOT NULL CHECK(length(spki_sha256)=32)
             );
             CREATE TABLE IF NOT EXISTS pool_authorizations (
                 pool_id TEXT PRIMARY KEY REFERENCES pools(id),
                 sequence INTEGER NOT NULL,
                 document TEXT NOT NULL
             );
             CREATE TABLE IF NOT EXISTS pool_recovery_invitations (
                 token_hash TEXT PRIMARY KEY REFERENCES invitations(token_hash) ON DELETE CASCADE,
                 pool_id TEXT NOT NULL UNIQUE REFERENCES pools(id)
             );
             CREATE TABLE IF NOT EXISTS pool_certificate_renewals (
                 pool_id TEXT PRIMARY KEY REFERENCES pools(id), csr TEXT NOT NULL,
                 certificate_hash TEXT NOT NULL, certificate TEXT NOT NULL
             );
             CREATE TABLE IF NOT EXISTS services (id TEXT PRIMARY KEY, document TEXT NOT NULL);
             CREATE TABLE IF NOT EXISTS fixed_pool_services (
                 pool_id TEXT PRIMARY KEY REFERENCES pools(id),
                 service_id TEXT NOT NULL UNIQUE REFERENCES services(id)
             );
             CREATE TABLE IF NOT EXISTS operations (
                 id TEXT PRIMARY KEY, service_id TEXT NOT NULL REFERENCES services(id),
                 document TEXT NOT NULL, task TEXT
             );
             CREATE INDEX IF NOT EXISTS operations_by_service ON operations(service_id);
             CREATE TABLE IF NOT EXISTS package_publishers (
                 id TEXT PRIMARY KEY, name TEXT NOT NULL UNIQUE, origin TEXT NOT NULL UNIQUE,
                 public_key TEXT NOT NULL, key_id TEXT NOT NULL, password TEXT NOT NULL
             );
             DROP TABLE IF EXISTS publisher_tokens;
             UPDATE package_publishers SET password = '' WHERE password != '';
             CREATE TABLE IF NOT EXISTS service_credentials (
                 service_id TEXT PRIMARY KEY REFERENCES services(id), key_seed BLOB,
                 realm_client TEXT, owner_invite TEXT
             );
             CREATE TABLE IF NOT EXISTS requests (
                 request_key TEXT PRIMARY KEY, fingerprint TEXT NOT NULL, result TEXT NOT NULL
             );
             CREATE TABLE IF NOT EXISTS local_releases (
                 service_id TEXT PRIMARY KEY REFERENCES services(id),
                 operator BLOB NOT NULL, approval BLOB NOT NULL
             );
             CREATE TABLE IF NOT EXISTS local_release_metadata (
                 service_id TEXT PRIMARY KEY REFERENCES services(id),
                 manifest TEXT NOT NULL, signature BLOB NOT NULL, manifest_lock TEXT
             );",
        )?;
        accelerator::ensure_schema(&connection)?;
        prepositioned::schema(&connection)?;
        direct_deployment::ensure_schema(&connection)?;
        boot_evidence::ensure_schema(&connection)?;
        fresh_vm::ensure_schema(&connection)?;
        for suffix in ["-wal", "-shm"] {
            let mut sidecar = path.as_os_str().to_os_string();
            sidecar.push(suffix);
            let sidecar_path = std::path::PathBuf::from(sidecar);
            if sidecar_path.exists() {
                std::fs::set_permissions(&sidecar_path, std::fs::Permissions::from_mode(0o600))?;
            }
        }
        Ok(Self(Mutex::new(connection), None, Default::default()))
    }

    fn tx<T>(&self, run: impl FnOnce(&Transaction<'_>) -> Result<T>) -> Result<T> {
        let mut connection = self
            .0
            .lock()
            .map_err(|_| anyhow::anyhow!("database lock failed"))?;
        let read_only =
            connection.pragma_query_value(None, "query_only", |row| row.get::<_, bool>(0))?;
        let behavior = if read_only {
            TransactionBehavior::Deferred
        } else {
            TransactionBehavior::Immediate
        };
        let tx = connection.transaction_with_behavior(behavior)?;
        let value = run(&tx)?;
        tx.commit()?;
        Ok(value)
    }

    fn placement_tx<T>(&self, run: impl FnOnce(&Transaction<'_>) -> Result<T>) -> Result<T> {
        let mut connection = self
            .0
            .lock()
            .map_err(|_| anyhow::anyhow!("database lock failed"))?;
        let tx = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let value = run(&tx)?;
        tx.commit()?;
        Ok(value)
    }

    fn read_tx<T>(&self, run: impl FnOnce(&Transaction<'_>) -> Result<T>) -> Result<T> {
        let mut connection = self
            .0
            .lock()
            .map_err(|_| anyhow::anyhow!("database lock failed"))?;
        let tx = connection.transaction()?;
        let value = run(&tx)?;
        tx.commit()?;
        Ok(value)
    }

    pub fn invite(&self, name: &str, hash: &str) -> Result<()> {
        self.tx(|tx| {
            let timestamp = now();
            tx.execute("DELETE FROM invitations WHERE expires <= ?1", [timestamp])?;
            tx.execute(
                "INSERT INTO invitations (token_hash,name,expires) VALUES (?1,?2,?3)",
                params![hash, name, timestamp + 600],
            )?;
            Ok(())
        })
    }

    pub fn invite_pool_recovery(&self, pool: Uuid, hash: &str) -> Result<()> {
        self.tx(|tx| {
            let id = pool.to_string();
            let timestamp = now();
            tx.execute(
                "DELETE FROM invitations WHERE expires <= ?1 OR token_hash IN
                    (SELECT token_hash FROM pool_recovery_invitations WHERE pool_id = ?2)",
                params![timestamp, id],
            )?;
            ensure!(
                tx.execute(
                    "INSERT INTO invitations (token_hash,name,expires)
                     SELECT ?1,name,?2 FROM pools WHERE id=?3",
                    params![hash, timestamp + 600, id],
                )? == 1,
                "unknown resource pool"
            );
            tx.execute(
                "INSERT INTO pool_recovery_invitations VALUES (?1,?2)",
                params![hash, id],
            )?;
            Ok(())
        })
    }

    pub fn enroll(
        &self,
        token_hash: &str,
        csr: &str,
        capacity: &Capacity,
        expected_pool: Option<Uuid>,
        issue: impl FnOnce(Uuid) -> Result<(Enrollment, String)>,
    ) -> Result<Enrollment> {
        self.tx(|tx| {
            let timestamp = now();
            tx.execute(
                "DELETE FROM invitations WHERE expires <= ?1 AND token_hash != ?2",
                params![timestamp, token_hash],
            )?;
            let (name, expires, existing_csr, response): (String, u64, Option<String>, Option<String>) = tx.query_row(
                "SELECT name,expires,csr,response FROM invitations WHERE token_hash=?1",
                [token_hash], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
            ).optional()?.context("invalid invitation")?;
            ensure!(expires > timestamp, "invitation has expired");
            let recovery_pool = tx.query_row(
                "SELECT pool_id FROM pool_recovery_invitations WHERE token_hash=?1",
                [token_hash], |row| row.get::<_, String>(0),
            ).optional()?.map(|id| id.parse::<Uuid>()).transpose()?;
            ensure!(
                expected_pool.is_none() || expected_pool == recovery_pool,
                "a recovery invitation for this resource pool is required"
            );
            if let Some(response) = response {
                ensure!(existing_csr.as_deref() == Some(csr), "invitation has already been used");
                return Ok(serde_json::from_str(&response)?);
            }
            let id = recovery_pool.unwrap_or_else(Uuid::new_v4);
            let (enrollment, certificate_hash) = issue(id)?;
            ensure!(enrollment.pool_id == id, "issued certificate for another pool");
            if recovery_pool.is_some() {
                tx.execute("UPDATE pools SET certificate_hash=?2,ready_boot=NULL WHERE id=?1",
                    params![id.to_string(), certificate_hash])?;
                tx.execute("DELETE FROM pool_certificate_renewals WHERE pool_id=?1", [id.to_string()])?;
            } else {
                tx.execute("INSERT INTO pools (id,name,certificate_hash,capacity,last_seen) VALUES (?1,?2,?3,?4,0)",
                    params![id.to_string(), name, certificate_hash, serde_json::to_string(capacity)?])?;
            }
            tx.execute("UPDATE invitations SET csr=?2,response=?3 WHERE token_hash=?1",
                params![token_hash, csr, serde_json::to_string(&enrollment)?])?;
            Ok(enrollment)
        })
    }

    pub fn renew_pool_certificate(
        &self,
        pool: Uuid,
        current_certificate: &str,
        csr: &str,
        issue: impl FnOnce(Uuid) -> Result<(Enrollment, String)>,
    ) -> Result<Enrollment> {
        self.tx(|tx| {
            let id = pool.to_string();
            let registered: bool = tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM pools WHERE id=?1 AND certificate_hash=?2)",
                params![id, current_certificate],
                |row| row.get(0),
            )?;
            ensure!(
                registered,
                "Agent certificate is not registered for this resource pool"
            );
            let pending = tx
                .query_row(
                    "SELECT certificate FROM pool_certificate_renewals WHERE pool_id=?1 AND csr=?2",
                    params![id, csr],
                    |row| row.get::<_, String>(0),
                )
                .optional()?;
            // Persist the entire response so a retry across CA rotation cannot
            // combine the pending leaf with a different issuer.
            if let Some(response) = pending {
                let enrollment: Enrollment = serde_json::from_str(&response)?;
                ensure!(
                    enrollment.pool_id == pool,
                    "pending certificate for another pool"
                );
                return Ok(enrollment);
            }
            let (enrollment, fingerprint) = issue(pool)?;
            ensure!(
                enrollment.pool_id == pool,
                "issued certificate for another pool"
            );
            tx.execute(
                "INSERT INTO pool_certificate_renewals VALUES (?1,?2,?3,?4)
                 ON CONFLICT(pool_id) DO UPDATE SET csr=excluded.csr,
                     certificate_hash=excluded.certificate_hash, certificate=excluded.certificate",
                params![id, csr, fingerprint, serde_json::to_string(&enrollment)?],
            )?;
            Ok(enrollment)
        })
    }

    /// Confirm the TLS peer without polling, claiming work or changing the active certificate.
    pub(crate) fn confirm_agent_identity(&self, pool: Uuid, fingerprint: &str) -> Result<()> {
        self.tx(|tx| {
            let known: bool = tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM pools WHERE id=?1 AND certificate_hash=?2
                 UNION ALL SELECT 1 FROM pool_certificate_renewals WHERE pool_id=?1 AND certificate_hash=?2)",
                params![pool.to_string(),fingerprint], |row| row.get(0))?;
            ensure!(known, "unregistered Agent certificate");
            Ok(())
        })
    }

    pub fn pools(&self) -> Result<Vec<Pool>> {
        self.tx(|tx| {
            let mut query = tx.prepare(
                "SELECT id,name,enabled,capacity,last_seen,fresh_asp,
                    EXISTS(SELECT 1 FROM fresh_test_boots WHERE pool_id=pools.id AND binding='{}')
                 FROM pools ORDER BY name,id",
            )?;
            let rows = query.query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, bool>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, u64>(4)?,
                    row.get::<_, bool>(5)?,
                    row.get::<_, bool>(6)?,
                ))
            })?;
            rows.map(|row| {
                let (id, name, enabled, capacity, last_seen, fresh_asp, legacy) = row?;
                // A reserved legacy pool has no usable binding. Keep it visible
                // without ever offering it for scheduling or parsing old grants.
                let id = id.parse()?;
                let ready_for_tasks = !legacy
                    && enabled
                    && recent(last_seen)
                    && (!fresh_asp || fresh_vm::ready(tx, id, None)?);
                Ok(Pool {
                    id,
                    ready_for_tasks,
                    fresh_asp,
                    assigned_service_id: if fresh_asp && !legacy {
                        fresh_vm::occupant(tx, id, None)?
                    } else {
                        None
                    },
                    name,
                    enabled,
                    online: recent(last_seen),
                    capacity: serde_json::from_str(&capacity)?,
                })
            })
            .collect()
        })
    }

    pub fn enable_pool(&self, id: Uuid, enabled: bool) -> Result<()> {
        self.tx(|tx| {
            ensure!(
                tx.execute(
                    "UPDATE pools SET enabled=?2 WHERE id=?1",
                    params![id.to_string(), enabled]
                )? == 1,
                "unknown resource pool"
            );
            Ok(())
        })
    }

    pub fn add_publisher(&self, publisher: &Publisher) -> Result<()> {
        self.tx(|tx| {
            let entry = &publisher.summary;
            tx.execute(
                "INSERT INTO package_publishers VALUES (?1,?2,?3,?4,?5,?6)",
                params![
                    entry.id.to_string(),
                    entry.name,
                    entry.url.as_str(),
                    "",
                    entry.key_id,
                    ""
                ],
            )
            .context("could not add Publisher; its name or URL may already be registered")?;
            Ok(())
        })
    }

    pub fn remove_publisher(&self, id: Uuid) -> Result<bool> {
        self.tx(|tx| {
            Ok(tx.execute(
                "DELETE FROM package_publishers WHERE id = ?1",
                [id.to_string()],
            )? == 1)
        })
    }

    pub fn publishers(&self) -> Result<Vec<PublisherSummary>> {
        self.tx(|tx| {
            let mut query =
                tx.prepare("SELECT id,name,origin,key_id FROM package_publishers ORDER BY name")?;
            let rows = query.query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get(1)?,
                    row.get::<_, String>(2)?,
                    row.get(3)?,
                ))
            })?;
            rows.map(|row| {
                let (id, name, url, key_id) = row?;
                Ok(PublisherSummary {
                    id: id.parse()?,
                    name,
                    url: url.parse()?,
                    key_id,
                })
            })
            .collect()
        })
    }

    pub fn publisher(&self, id: Uuid) -> Result<Publisher> {
        self.tx(|tx| {
            let (name, url, key_id): (String, String, String) = tx
                .query_row(
                    "SELECT name,origin,key_id FROM package_publishers WHERE id=?1",
                    [id.to_string()],
                    |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
                )
                .optional()?
                .context("unknown actr publisher")?;
            Ok(Publisher {
                summary: PublisherSummary {
                    id,
                    name,
                    url: url.parse()?,
                    key_id,
                },
            })
        })
    }

    pub(crate) fn with_workload_config(
        mut self,
        path: Option<&Path>,
        mut grants: actr_protocol::managed_egress::ManagedHttpGrants,
    ) -> Result<Self> {
        crate::workload_config::normalize_grants(&mut grants)?;
        self.1 = path
            .map(crate::workload_config::ConfigKey::read)
            .transpose()?;
        self.2 = grants;
        Ok(self)
    }

    pub(crate) fn workload_key(&self) -> Result<&crate::workload_config::ConfigKey> {
        self.1
            .as_ref()
            .context("ASP workload configuration encryption is not configured")
    }

    pub fn prepared(&self, key: &str, fingerprint: &str) -> Result<Option<Service>> {
        self.tx(|tx| {
            request(tx, key, fingerprint)?
                .map(|id| load_service(tx, id.parse()?))
                .transpose()
        })
    }

    #[cfg(any(test, feature = "test-fixtures"))]
    pub fn prepare(
        &self,
        package: Package,
        name: String,
        pool: Uuid,
        resources: Resources,
        key: &str,
        fingerprint: &str,
    ) -> Result<Service> {
        self.prepare_configured(
            package,
            name,
            pool,
            resources,
            (key, fingerprint),
            Default::default(),
        )
    }

    pub(crate) fn prepare_configured(
        &self,
        package: Package,
        name: String,
        pool: Uuid,
        resources: Resources,
        (key, fingerprint): (&str, &str),
        configuration: PreparedConfig,
    ) -> Result<Service> {
        self.placement_tx(|tx| {
            if let Some(id) = request(tx, key, fingerprint)? {
                return load_service(tx, id.parse()?);
            }
            let service = self.configured_service(
                tx,
                name,
                NewService {
                    package,
                    pool,
                    resources,
                    configuration,
                },
            )?;
            save_service(tx, &service)?;
            remember(tx, key, fingerprint, service.id)?;
            Ok(service)
        })
    }

    fn configured_service(
        &self,
        tx: &Transaction<'_>,
        name: String,
        input: NewService,
    ) -> Result<Service> {
        self.configured_service_with_id(tx, name, input, Uuid::new_v4())
    }
    fn configured_service_with_id(
        &self,
        tx: &Transaction<'_>,
        name: String,
        input: NewService,
        id: Uuid,
    ) -> Result<Service> {
        let NewService {
            package,
            pool,
            resources,
            configuration,
        } = input;
        validate_resources(resources)?;
        let mut service = insert_service_with_id(tx, package, name, id)?;
        if !configuration.values.is_empty() || !configuration.terminals.is_empty() {
            service.workload_config = Some(self.workload_key()?.seal(
                service.id,
                &service.package.service.sha256,
                &configuration,
            )?);
        }
        service.prepared_resources = Some(resources);
        check_pool(tx, pool, &service)?;
        service.pool_id = Some(pool);
        Ok(service)
    }

    pub(crate) fn inline_bindings(
        &self,
        operation: Uuid,
        fingerprint: &str,
    ) -> Result<Option<InlineBindings>> {
        self.tx(|tx| inline_bindings(tx, operation, fingerprint))
    }

    pub(crate) fn reserve_inline(
        &self,
        operation: Uuid,
        fingerprint: &str,
        primary: &str,
        services: BTreeMap<String, NewService>,
    ) -> Result<InlineBindings> {
        self.placement_tx(|tx| {
            if let Some(prior) = inline_bindings(tx, operation, fingerprint)? {
                recover_inline_leases(self, tx, operation, now())?;
                return Ok(prior);
            }
            let mut ids = BTreeMap::new();
            let deadline = now() + LEASE_SECONDS;
            for (alias, spec) in services {
                let mut service = self.configured_service(tx, alias.clone(), spec)?;
                service.state = "application_reserved".into();
                service.inline_operation = Some(operation);
                service.lease_id = Some(operation);
                service.lease_until = Some(deadline);
                // A later placement in this transaction must see this pool debit.
                save_service(tx, &service)?;
                ids.insert(alias, service.id);
            }
            let service_id = ids.remove(primary).context("missing primary Service")?;
            let bindings = InlineBindings {
                service_id,
                dependency_services: ids,
            };
            tx.execute(
                "INSERT INTO requests(request_key, fingerprint, result) VALUES(?1,?2,?3)",
                params![
                    format!("inline:{operation}"),
                    fingerprint,
                    serde_json::to_string(&bindings)?
                ],
            )?;
            Ok(bindings)
        })
    }

    /// An uncommitted Admin request may be retried. Release only its temporary
    /// leases, leaving identity and sealed inputs available for that retry.
    pub(crate) fn release_inline(&self, operation: Uuid, fingerprint: &str) -> Result<()> {
        self.placement_tx(|tx| {
            tx.execute(
                "UPDATE services SET document=json_set(document,'$.lease_until',0)
                 WHERE json_extract(document,'$.inline_operation')=?1
                   AND json_extract(document,'$.lease_id')=?1
                   AND json_extract(document,'$.state')='application_reserved'
                   AND json_extract(document,'$.lease_until') IS NOT NULL
                   AND EXISTS (SELECT 1 FROM requests WHERE request_key=?2 AND fingerprint=?3)",
                params![
                    operation.to_string(),
                    format!("inline:{operation}"),
                    fingerprint
                ],
            )?;
            Ok(())
        })
    }

    pub fn place_prepared(&self, id: Uuid, pool: Uuid, resources: Resources) -> Result<Service> {
        self.placement_tx(|tx| {
            let mut service = load_service(tx, id)?;
            ensure!(
                service.state == "available"
                    && service.realm.is_none()
                    && service.deployment.is_none(),
                "only an available prepared Service can change placement"
            );
            if let Some(old) = service.pool_id
                && old != pool
                && direct_deployment::fresh_test_pool(tx, old)?.is_some()
            {
                anyhow::bail!("delete the boot-bound Service before changing pools");
            }
            if Self::check_fixed_placement_change(tx, &service, pool, resources)? {
                return Ok(service);
            }
            validate_resources(resources)?;
            service.prepared_resources = Some(resources);
            check_pool(tx, pool, &service)?;
            self.open_workload_config(pool, &service)?;
            service.pool_id = Some(pool);
            save_service(tx, &service)?;
            Ok(service)
        })
    }

    pub fn delete_prepared(&self, id: Uuid) -> Result<()> {
        self.placement_tx(|tx| {
            let mut service = load_service(tx, id)?;
            if service.state == "deleted" {
                return Ok(());
            }
            ensure!(
                service.state == "available"
                    && service.realm.is_none()
                    && service.deployment.is_none(),
                "only an available prepared Service can be deleted"
            );
            fresh_vm::release(tx, service.id)?;
            service.mark_deleted();
            service.pool_id = None;
            tx.execute(
                "DELETE FROM fixed_pool_services WHERE service_id=?1",
                [service.id.to_string()],
            )?;
            save_service(tx, &service)
        })
    }

    pub fn attach_front(
        &self,
        id: Uuid,
        publisher: Uuid,
        service_digest: &str,
        front: Artifact,
    ) -> Result<Service> {
        self.tx(|tx| {
            let mut service = load_service(tx, id)?;
            ensure!(
                service.state == "available"
                    && service.package.publisher_id == Some(publisher)
                    && service.package.service.sha256 == service_digest,
                "Service is no longer available for Front selection"
            );
            service.package.front = Some(front);
            save_service(tx, &service)?;
            Ok(service)
        })
    }

    pub fn services(&self) -> Result<Vec<Service>> {
        self.tx(|tx| {
            let mut query = tx.prepare("SELECT document FROM services ORDER BY rowid DESC")?;
            let rows = query.query_map([], |row| row.get::<_, String>(0))?;
            rows.map(|row| {
                let mut service = serde_json::from_str(&row?)?;
                expire(&mut service);
                Ok(service)
            })
            .collect()
        })
    }

    pub fn reserve(&self, id: Uuid, pool: Uuid) -> Result<Service> {
        self.tx(|tx| {
            let mut service = load_service(tx, id)?;
            ensure!(
                service.deployment.is_none() && service.state == "available",
                "Service is not available"
            );
            ensure!(
                service.pool_id == Some(pool),
                "Service is bound to a different resource pool"
            );
            check_pool(tx, pool, &service)?;
            self.check_workload_config(&service)?;
            service.state = "reserved".into();
            service.pool_id = Some(pool);
            service.lease_id = Some(Uuid::new_v4());
            service.lease_until = Some(now() + LEASE_SECONDS);
            save_service(tx, &service)?;
            Ok(service)
        })
    }

    pub fn alter_lease(&self, id: Uuid, lease: Uuid, renew: bool) -> Result<Service> {
        self.tx(|tx| {
            let mut service = load_service(tx, id)?;
            ensure!(
                service.state == "reserved" && service.lease_id == Some(lease),
                "lease has expired or does not match"
            );
            if renew {
                service.lease_until = Some(now() + LEASE_SECONDS);
            } else {
                service.state = "available".into();
                service.lease_id = None;
                service.lease_until = None;
            }
            save_service(tx, &service)?;
            Ok(service)
        })
    }

    pub fn initialize(
        &self,
        id: Uuid,
        lease: Uuid,
        request_key: &str,
        domain: &str,
        open: bool,
    ) -> Result<Operation> {
        self.tx(|tx| {
            let fingerprint = format!("initialize:{id}:{lease}:{open}");
            if let Some(id) = request(tx, request_key, &fingerprint)? {
                return load_operation(tx, id.parse()?);
            }
            let mut service = load_service(tx, id)?;
            ensure!(
                service.state == "reserved" && service.lease_id == Some(lease),
                "lease has expired or does not match"
            );
            self.check_workload_config(&service)?;
            let prefix = if service.package.publisher_id.is_some() {
                "service"
            } else {
                "echo"
            };
            let operation = initialize_service(tx, &mut service, prefix, domain, open)?;
            remember(tx, request_key, &fingerprint, operation.id)?;
            Ok(operation)
        })
    }

    pub fn published_deployment(&self, key: &str, fingerprint: &str) -> Result<Option<Operation>> {
        self.tx(|tx| {
            request(tx, key, fingerprint)?
                .map(|id| load_operation(tx, id.parse()?))
                .transpose()
        })
    }

    pub fn deploy_published(
        &self,
        package: Package,
        input: &crate::protocol::StartPublished,
        key: &str,
        fingerprint: &str,
        domain: &str,
    ) -> Result<Operation> {
        self.tx(|tx| {
            if let Some(id) = request(tx, key, fingerprint)? {
                return load_operation(tx, id.parse()?);
            }
            let mut service = insert_service(tx, package, input.name.clone())?;
            service.pool_id = Some(input.pool_id);
            let operation = initialize_service(tx, &mut service, "service", domain, input.open)?;
            remember(tx, key, fingerprint, operation.id)?;
            Ok(operation)
        })
    }

    pub fn provisioning(&self) -> Result<Vec<(Service, Operation)>> {
        self.tx(|tx| {
            let mut query = tx.prepare(
                "SELECT document FROM operations
                 WHERE task IS NULL
                   AND json_extract(document, '$.needs_realm') = 1
                   AND json_extract(document, '$.phase') = 'queued'
                 ORDER BY rowid",
            )?;
            let rows = query.query_map([], |row| row.get::<_, String>(0))?;
            let mut pending = Vec::new();
            for row in rows {
                let operation: Operation = serde_json::from_str(&row?)?;
                pending.push((load_service(tx, operation.service_id)?, operation));
            }
            Ok(pending)
        })
    }

    pub(crate) fn reserve_application(
        &self,
        operation: Uuid,
        services: &[ApplicationService],
        hold: ApplicationHold,
    ) -> Result<()> {
        self.tx(|tx| reserve_application_services(self, tx, operation, services, hold))
    }

    pub(crate) fn application_placements(
        &self,
        operation: Uuid,
        services: &[Uuid],
    ) -> Result<BTreeMap<Uuid, Uuid>> {
        self.tx(|tx| application_placements(tx, operation, services))
    }

    pub(crate) fn cancel_application(&self, operation: Uuid) -> Result<()> {
        self.tx(|tx| {
            let deployment_key = format!("application:{operation}");
            let dispatched: bool = tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM requests WHERE request_key=?1)",
                [&deployment_key],
                |row| row.get(0),
            )?;
            ensure!(
                !dispatched,
                "Application deployment has already been queued"
            );
            let key = format!("application-canceled:{operation}");
            if request(tx, &key, "canceled")?.is_some() {
                return Ok(());
            }
            tx.execute(
                "UPDATE services SET document=json_remove(json_set(document,
                     '$.state','deleted', '$.pool_id',NULL, '$.lease_id',NULL, '$.lease_until',NULL),
                     '$.workload_config')
                 WHERE json_extract(document,'$.state')='application_reserved'
                   AND json_extract(document,'$.inline_operation')=?1
                   AND json_extract(document,'$.lease_id')=?1",
                [operation.to_string()],
            )?;
            tx.execute(
                "UPDATE services SET document=json_set(document,
                     '$.state', 'available',
                     '$.lease_id', NULL, '$.lease_until', NULL)
                 WHERE json_extract(document, '$.state') = 'application_reserved'
                     AND json_extract(document, '$.lease_id') = ?1",
                [operation.to_string()],
            )?;
            remember(tx, &key, "canceled", operation)
        })
    }

    pub fn launch_application(
        &self,
        input: &crate::protocol::DispatchApplication,
        services: Vec<ApplicationService>,
        fingerprint: &str,
        realm: &str,
        open: bool,
    ) -> Result<Operation> {
        let key = format!("application:{}", input.operation_id);
        self.tx(|tx| {
            if let Some(id) = request(tx, &key, fingerprint)? {
                return load_operation(tx, id.parse()?);
            }
            reserve_application_services(
                self,
                tx,
                input.operation_id,
                &services,
                ApplicationHold::Dispatch,
            )?;
            let ids = services
                .iter()
                .map(|service| service.id)
                .collect::<Vec<_>>();
            ensure!(
                application_placements(tx, input.operation_id, &ids)? == input.placements,
                "Application placements differ from the bound Services"
            );
            let mut primary = None;
            for placement in services {
                let mut service = load_service(tx, placement.id)?;
                service.package.front = None;
                service.application = Some(Application {
                    signed_profile: Some(input.realm_profile.clone()),
                    generate_peer_acl: true,
                    dependencies: placement.dependencies,
                    agent_redeems_invite: input.agent_redeems_invite,
                });
                service.realm = Some(realm.to_owned());
                let operation_id = if service.id == input.service_id {
                    input.operation_id
                } else {
                    Uuid::new_v4()
                };
                let operation = schedule_initialization(tx, &mut service, operation_id, open)?;
                if service.id == input.service_id {
                    primary = Some(operation);
                }
            }
            let primary = primary.context("application has no primary prepared Service")?;
            remember(tx, &key, fingerprint, primary.id)?;
            Ok(primary)
        })
    }

    pub fn dependency_bindings(&self, operation: &Operation) -> Result<Option<DependencyBindings>> {
        self.tx(|tx| {
            let mut service = load_service(tx, operation.service_id)?;
            if service.revision != operation.revision {
                return Ok(None);
            }
            check_dependencies(tx, &mut service)
        })
    }

    pub fn provisioned(
        &self,
        mut operation: Operation,
        mut deployment: Deployment,
        realm_client: Option<actr_protocol::realm_membership::RealmClientKeyFile>,
    ) -> Result<()> {
        self.tx(|tx| {
            let mut service = load_service(tx, operation.service_id)?;
            ensure!(
                service.revision == operation.revision,
                "stale provisioning operation"
            );
            // Provisioning calls Loran asynchronously. Dependencies can change
            // before its result is persisted or before the Agent claims the task.
            let Some(bindings) = check_dependencies(tx, &mut service)? else {
                return Ok(());
            };
            deployment.dependencies = bindings;
            let credentials = realm_client
                .as_ref()
                .map(serde_json::to_string)
                .transpose()?;
            tx.execute(
                "UPDATE service_credentials SET realm_client=?2 WHERE service_id=?1",
                params![service.id.to_string(), credentials],
            )?;
            // Only the in-memory task delivered to the Agent may contain plaintext.
            ensure!(
                deployment.workload_config.is_empty() && deployment.http_terminals.is_empty(),
                "workload configuration must be supplied at task delivery"
            );
            service.deployment = Some(deployment);
            operation.needs_realm = false;
            operation.phase = Phase::WaitingForAgent;
            operation.detail = "App Profile verified. Waiting for the assigned Agent.".into();
            save_service(tx, &service)?;
            queue(tx, &service, &operation)
        })
    }

    pub fn service_key(&self, id: Uuid) -> Result<ed25519_dalek::SigningKey> {
        self.tx(|tx| {
            let key: Vec<u8> = tx.query_row(
                "SELECT key_seed FROM service_credentials WHERE service_id=?1",
                [id.to_string()],
                |row| row.get(0),
            )?;
            let key: [u8; 32] = key
                .try_into()
                .map_err(|_| anyhow::anyhow!("invalid stored Service key"))?;
            Ok(ed25519_dalek::SigningKey::from_bytes(&key))
        })
    }

    pub fn record_owner_invite(&self, id: Uuid, invite: &str) -> Result<()> {
        self.tx(|tx| {
            tx.execute("UPDATE service_credentials SET owner_invite=COALESCE(owner_invite, ?2) WHERE service_id=?1",
                params![id.to_string(), invite])?;
            Ok(())
        })
    }

    pub fn owner_invite(&self, id: Uuid) -> Result<Option<String>> {
        self.tx(|tx| {
            Ok(tx
                .query_row(
                    "SELECT owner_invite FROM service_credentials WHERE service_id=?1",
                    [id.to_string()],
                    |row| row.get(0),
                )
                .optional()?
                .flatten())
        })
    }

    pub fn provisioning_failed(&self, mut operation: Operation, detail: String) -> Result<()> {
        self.tx(|tx| {
            let mut service = load_service(tx, operation.service_id)?;
            ensure!(
                service.revision == operation.revision,
                "stale provisioning failure"
            );
            service.state = "failed".into();
            operation.phase = Phase::Failed;
            // Keep the Realm policy for a retry; the error is rendered separately.
            operation.detail = format!("{}\n{detail}", operation.detail);
            save_service(tx, &service)?;
            save_operation(tx, &operation)
        })
    }

    pub fn action(&self, id: Uuid, action: Action, key: &str) -> Result<Operation> {
        self.action_with_policy(id, action, key, false, None)
    }

    pub(crate) fn action_with_audience(
        &self,
        id: Uuid,
        action: Action,
        key: &str,
        audience: Option<&str>,
    ) -> Result<Operation> {
        self.action_with_policy(id, action, key, false, audience)
    }

    pub(crate) fn restart_unhealthy_service(
        &self,
        id: Uuid,
        request_id: Uuid,
    ) -> Result<Operation> {
        self.action_with_policy(
            id,
            Action::Restart,
            &format!("restart-unhealthy-service:{request_id}"),
            true,
            None,
        )
    }

    fn action_with_policy(
        &self,
        id: Uuid,
        action: Action,
        key: &str,
        require_unhealthy: bool,
        audience: Option<&str>,
    ) -> Result<Operation> {
        self.tx(|tx| {
            let fingerprint = format!("{action:?}:{id}");
            if let Some(id) = request(tx, key, &fingerprint)? {
                return load_operation(tx, id.parse()?);
            }
            let mut service = load_service(tx, id)?;
            let is_fixed = Self::has_fixed_placement(tx, id)?;
            if is_fixed && matches!(action, Action::Start | Action::Restart) {
                let audience = audience.context("missing ASP audience for fixed Service")?;
                let current = Self::verified_local_selection(tx, &service, audience)?
                    .context("missing local release")?;
                authority::allow_start(tx, &current)?;
            }
            if is_fixed && action == Action::Delete {
                accelerator::ensure_schema(tx)?;
                let leased: bool = tx.query_row(
                    "SELECT EXISTS(SELECT 1 FROM accelerator_leases
                     WHERE json_extract(owner,'$.service_id')=?1 AND state!='released')",
                    [id.to_string()],
                    |row| row.get(0),
                )?;
                ensure!(
                    !leased,
                    "cannot delete a fixed Service with an unreleased accelerator lease"
                );
            }
            if require_unhealthy {
                ensure!(
                    service.application.is_some()
                        && service.state == "running"
                        && service.workload_health(now()).0 == WorkloadHealth::NotReady,
                    "only managed Services reported as not ready can be restarted here"
                );
                let last_seen: Option<u64> = tx
                    .query_row(
                        "SELECT last_seen FROM pools WHERE id=?1",
                        [service.pool_id.map(|pool| pool.to_string())],
                        |row| row.get(0),
                    )
                    .optional()?;
                ensure!(
                    last_seen.is_some_and(recent),
                    "Service resource pool is offline"
                );
            }
            if service.state == "blocked" {
                // A previously deployed actr can lose a dependency while starting
                // again. Supersede that task and queue normal Agent cleanup in the
                // same transaction. An initial deployment still uses cancellation.
                ensure!(
                    action == Action::Delete
                        && service.application.is_some()
                        && service.actr_id.is_some()
                        && service.deployment.is_some()
                        && service.pool_id.is_some(),
                    "only a deployed blocked Service can be deleted"
                );
                let active = latest_service_operation(tx, id)?;
                ensure!(
                    active.service_id == id
                        && active.revision == service.revision
                        && matches!(active.action, Action::Start | Action::Restart)
                        && matches!(
                            active.phase,
                            Phase::Queued
                                | Phase::WaitingForAgent
                                | Phase::WaitingForInvite
                                | Phase::Running
                        ),
                    "Service has no active blocked start or restart"
                );
                cancel_operation(tx, active, "Superseded by Service deletion")?;
            } else {
                ensure!(
                    matches!(service.state.as_str(), "running" | "stopped" | "failed"),
                    "Service has no completed deployment action"
                );
            }
            ensure!(
                action != Action::Start || matches!(service.state.as_str(), "stopped" | "failed"),
                "only stopped or failed Services can be started"
            );
            if service.deployment.is_none() {
                if service.state == "failed"
                    && action == Action::Delete
                    && service.application.is_none()
                {
                    let mut operation = begin_operation(tx, &mut service, action)?;
                    service.pool_id = None;
                    service.lease_id = None;
                    service.lease_until = None;
                    let needs_retirement =
                        service.realm.is_some() && !realm_has_other_services(tx, &service)?;
                    if needs_retirement {
                        service.state = "retiring".into();
                        operation.phase = Phase::Running;
                        operation.detail = "Retiring Realm".into();
                    } else {
                        fresh_vm::release(tx, service.id)?;
                        service.mark_deleted();
                        operation.phase = Phase::Succeeded;
                        operation.detail = "Deleted failed unprovisioned Service".into();
                        tx.execute(
                            "DELETE FROM fixed_pool_services WHERE service_id=?1",
                            [service.id.to_string()],
                        )?;
                        tx.execute(
                            "DELETE FROM service_credentials WHERE service_id=?1",
                            [service.id.to_string()],
                        )?;
                    }
                    save_service(tx, &service)?;
                    save_operation(tx, &operation)?;
                    remember(tx, key, &fingerprint, operation.id)?;
                    return Ok(operation);
                }
                ensure!(
                    service.state == "failed" && action == Action::Start,
                    "Service has not been provisioned"
                );
                let previous = latest_service_operation(tx, id)?;
                let mut operation = begin_operation(tx, &mut service, action)?;
                operation.needs_realm = true;
                operation.detail = previous
                    .detail
                    .lines()
                    .next()
                    .unwrap_or("invite-only")
                    .into();
                save_operation(tx, &operation)?;
                remember(tx, key, &fingerprint, operation.id)?;
                return Ok(operation);
            }
            if matches!(action, Action::Start | Action::Restart)
                && let Some(pool) = service.pool_id
                && fresh_vm::managed(tx, pool)?
            {
                fresh_vm::require_start(tx, pool, &service)?;
            }
            let operation = begin_operation(tx, &mut service, action)?;
            queue(tx, &service, &operation)?;
            remember(tx, key, &fingerprint, operation.id)?;
            Ok(operation)
        })
    }

    pub fn cancel_service_deployment(&self, id: Uuid, request_id: Uuid) -> Result<Operation> {
        let key = format!("cancel-service-deployment:{request_id}");
        let fingerprint = id.to_string();
        self.tx(|tx| {
            if let Some(id) = request(tx, &key, &fingerprint)? {
                return load_operation(tx, id.parse()?);
            }
            let mut service = load_service(tx, id)?;
            ensure!(
                service.application.is_some()
                    && service.actr_id.is_none()
                    && matches!(
                        service.state.as_str(),
                        "pending" | "blocked" | "failed" | "cancel_failed"
                    ),
                "Service has no cancelable managed deployment"
            );
            let active = latest_service_operation(tx, id)?;
            let needs_cleanup = active.claimed
                || active.phase == Phase::Running
                || active.cancel_deployment
                // Older journals or an earlier failed start can have left resources.
                || (service.revision > 1 && service.deployment.is_some())
                || (active.phase == Phase::Failed && service.deployment.is_some());
            cancel_operation(tx, active, "Deployment canceled by administrator")?;

            let mut cancellation = begin_operation(tx, &mut service, Action::Delete)?;
            cancellation.cancel_deployment = true;
            if needs_cleanup {
                service.state = "canceling".into();
                cancellation.detail = "Waiting for Agent to clean up canceled deployment".into();
                queue(tx, &service, &cancellation)?;
            } else {
                finish_service_cancellation(tx, &mut service)?;
                cancellation.phase = Phase::Succeeded;
                cancellation.detail = "Deployment canceled and reservation released".into();
                save_operation(tx, &cancellation)?;
            }
            save_service(tx, &service)?;
            remember(tx, &key, &fingerprint, cancellation.id)?;
            Ok(cancellation)
        })
    }

    pub fn operations(&self) -> Result<Vec<Operation>> {
        self.tx(|tx| {
            let mut query = tx.prepare("SELECT document FROM operations ORDER BY rowid DESC")?;
            let rows = query.query_map([], |row| row.get::<_, String>(0))?;
            rows.map(|row| Ok(serde_json::from_str(&row?)?)).collect()
        })
    }

    pub fn service(&self, id: Uuid) -> Result<Service> {
        self.tx(|tx| load_service(tx, id))
    }

    pub fn operation(&self, id: Uuid) -> Result<Operation> {
        self.tx(|tx| load_operation(tx, id))
    }

    #[cfg(test)]
    pub(crate) fn poll(
        &self,
        pool: Uuid,
        certificate: &str,
        capacity: &Capacity,
        reports: &[Report],
        observations: &[WorkloadObservation],
        busy: bool,
    ) -> Result<Option<Task>> {
        self.record_poll(
            pool,
            certificate,
            None,
            &Poll {
                capacity: capacity.clone(),
                reports: reports.to_vec(),
                observations: observations.to_vec(),
                busy,
                managed_service_invite_v1: false,
                ready_boot: None,
                fresh_asp_deployment_v1: false,
            },
        )?;
        if busy {
            return Ok(None);
        }
        self.poll_next_task(pool, certificate, false, |_| unreachable!())
            .map(|task| task.map(|delivery| delivery.task))
    }

    pub(crate) fn publish_pool_authorization(
        &self,
        pool: Uuid,
        authorization: &asp_protocol::authorization::PoolAuthorization,
    ) -> Result<bool> {
        ensure!(
            authorization.valid_transport(),
            "invalid pool authorization delivery"
        );
        self.tx(|tx| {
            ensure!(
                direct_deployment::fresh_test_pool(tx, pool)?.is_none(),
                "fresh Test pool cannot receive legacy pool authorizations"
            );
            let id = pool.to_string();
            let document = serde_json::to_string(authorization)?;
            let updated = tx.execute(
                "INSERT INTO pool_authorizations (pool_id, sequence, document)
                 SELECT id, ?2, ?3 FROM pools WHERE id = ?1
                 ON CONFLICT(pool_id) DO UPDATE SET
                     sequence = excluded.sequence, document = excluded.document
                 WHERE excluded.sequence > pool_authorizations.sequence
                     OR (excluded.sequence = pool_authorizations.sequence
                         AND excluded.document = pool_authorizations.document)",
                params![id, authorization.sequence, document],
            )?;
            Ok(updated == 1)
        })
    }

    pub(crate) fn pool_authorization(
        &self,
        pool: Uuid,
        certificate: &str,
    ) -> Result<Option<asp_protocol::authorization::PoolAuthorization>> {
        self.tx(|tx| {
            let document: Option<Option<String>> = tx
                .query_row(
                    "SELECT CASE WHEN enabled = 1 THEN authorization.document END
                     FROM pools LEFT JOIN pool_authorizations authorization
                         ON authorization.pool_id = pools.id
                     WHERE pools.id = ?1 AND pools.certificate_hash = ?2",
                    params![pool.to_string(), certificate],
                    |row| row.get(0),
                )
                .optional()?;
            let document =
                document.context("Agent certificate is not registered for this resource pool")?;
            document
                .as_deref()
                .map(serde_json::from_str)
                .transpose()
                .map_err(Into::into)
        })
    }

    pub(crate) fn record_poll(
        &self,
        pool: Uuid,
        certificate: &str,
        spki_sha256: Option<[u8; 32]>,
        request: &Poll,
    ) -> Result<()> {
        self.tx(|tx| {
            let id = pool.to_string();
            // Keep the current certificate usable until the Agent polls with its persisted replacement.
            if tx.execute(
                "UPDATE pools SET certificate_hash=?2,ready_boot=NULL WHERE id=?1 AND EXISTS
                     (SELECT 1 FROM pool_certificate_renewals WHERE pool_id=?1 AND certificate_hash=?2)",
                params![id, certificate],
            )? == 1 {
                tx.execute("DELETE FROM pool_certificate_renewals WHERE pool_id=?1", [&id])?;
            }
            let prior: String = tx
                .query_row(
                    "SELECT capacity FROM pools WHERE id=?1 AND certificate_hash=?2",
                    params![id, certificate],
                    |row| row.get(0),
                )
                .optional()?
                .context("Agent certificate is not registered for this resource pool")?;
            let prior: Capacity = serde_json::from_str(&prior)?;
            ensure!(
                prior.backend == request.capacity.backend,
                "resource pool backend changed"
            );
            if let Some(spki_sha256) = spki_sha256 {
                ensure!(spki_sha256 != [0; 32], "missing authenticated Agent key");
                tx.execute(
                    "INSERT INTO pool_agent_keys(pool_id,certificate_hash,spki_sha256) VALUES(?1,?2,?3)
                     ON CONFLICT(pool_id) DO UPDATE SET certificate_hash=excluded.certificate_hash,
                         spki_sha256=excluded.spki_sha256
                     WHERE certificate_hash!=excluded.certificate_hash OR spki_sha256!=excluded.spki_sha256",
                    params![id, certificate, spki_sha256.as_slice()],
                )?;
            }
            let ready = fresh_vm::observed_boot(tx, pool, spki_sha256, request)?;
            tx.execute(
                "UPDATE pools SET capacity=?2,last_seen=?3,fresh_asp=fresh_asp OR ?4,ready_boot=?5
                 WHERE id=?1",
                params![id, serde_json::to_string(&request.capacity)?, now(),
                    request.fresh_asp_deployment_v1, ready.as_ref().map(|hash| hash.as_slice())],
            )?;
            // Older Agents may include a scan taken while the start was still
            // pending. Apply the first successful start after that scan.
            for observation in &request.observations {
                apply_observation(tx, pool, observation, now())?;
            }
            for report in &request.reports {
                apply_report(tx, pool, report)?;
            }
            Ok(())
        })
    }

    /// Read the public key observed on the currently registered certificate.
    /// A key from the old certificate cannot authorize a renewed identity.
    pub fn authenticated_pool_key(&self, pool: Uuid) -> Result<[u8; 32]> {
        self.read_tx(|tx| authenticated_pool_key(tx, pool))
    }

    #[cfg(test)]
    pub(crate) fn poll_next_task(
        &self,
        pool: Uuid,
        certificate: &str,
        invite_capable: bool,
        offer_invite: impl FnMut(&Task) -> Result<ServiceAdmission>,
    ) -> Result<Option<DeliveredTask>> {
        self.poll_with_grants(
            pool,
            certificate,
            invite_capable,
            false,
            None,
            offer_invite,
            |_| Ok(()),
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn poll_with_grants(
        &self,
        pool: Uuid,
        certificate: &str,
        invite_capable: bool,
        direct_capable: bool,
        audience: Option<&str>,
        offer_invite: impl FnMut(&Task) -> Result<ServiceAdmission>,
        grant: impl Fn(&mut Deployment) -> Result<()>,
    ) -> Result<Option<DeliveredTask>> {
        self.tx(|tx| {
            let enabled: bool = tx
                .query_row(
                    "SELECT enabled FROM pools WHERE id=?1 AND certificate_hash=?2",
                    params![pool.to_string(), certificate],
                    |row| row.get(0),
                )
                .optional()?
                .context("Agent certificate is not registered for this resource pool")?;
            claim_next_task(
                tx,
                pool,
                enabled,
                invite_capable,
                direct_capable,
                offer_invite,
                |service| self.open_workload_config(pool, service),
                |tx, service, deployment| {
                    if Self::has_fixed_placement(tx, service.id)? {
                        let audience =
                            audience.context("missing ASP audience for fixed Service")?;
                        let release = Self::verified_local_selection(tx, service, audience)?
                            .context("missing signed fixed Service selection")?;
                        authority::allow_start(tx, &release)?;
                        // Local preparation authenticates detached publisher metadata and
                        // rejects HTTP and custom configuration. The Agent verifies the
                        // signed archive again on the approved pool, even on a cache hit.
                        ensure!(
                            serde_json::to_value(&deployment.package)?
                                == serde_json::to_value(&release.package)?
                                && deployment.package_ref.as_deref()
                                    == Some(release.package_ref.as_str())
                                && deployment.workload_config.is_empty()
                                && deployment.public_https.is_empty()
                                && deployment.streaming_https.is_empty()
                                && deployment.http_terminals.is_empty(),
                            "fixed Service task differs from its signed local placement"
                        );
                        Ok(())
                    } else if let Some(r) = prepositioned::for_task(tx, pool, deployment)? {
                        let grants = r.grants(&deployment.workload_config)?;
                        deployment.public_https = grants.public_https;
                        deployment.streaming_https = grants.streaming_https;
                        deployment.http_terminals = grants.http_terminals;
                        Ok(())
                    } else {
                        grant(deployment)
                    }
                },
            )
        })
    }

    pub(crate) fn http_grants(
        &self,
        pool: Uuid,
        digest: &str,
    ) -> Option<&BTreeMap<String, actr_protocol::managed_egress::ManagedHttpTerminal>> {
        self.2.get(&pool)?.get(digest)
    }

    pub(crate) fn check_workload_config(&self, service: &Service) -> Result<()> {
        let pool = service.pool_id.context("Service has no resource pool")?;
        self.open_workload_config(pool, service).map(drop)
    }

    fn open_workload_config(&self, pool: Uuid, service: &Service) -> Result<PreparedConfig> {
        let Some(sealed) = &service.workload_config else {
            return Ok(Default::default());
        };
        let digest = &service.package.service.sha256;
        let config = self.workload_key()?.open(service.id, digest, sealed)?;
        let grants = self.http_grants(pool, digest);
        ensure!(
            config.terminals.iter().all(|(alias, grant)| {
                grants.and_then(|grants| grants.get(alias)) == Some(grant)
            }),
            "resource pool HTTP grant does not match the prepared Service"
        );
        Ok(config)
    }

    /// Hold the same ASP store lock used to change task revisions throughout
    /// the in-process issuer transaction. This is a read transaction in ASP.
    pub(crate) fn with_invite_task<T>(
        &self,
        pool: Uuid,
        certificate: &str,
        service_id: Uuid,
        operation_id: Uuid,
        audience: &str,
        run: impl FnOnce(Task, Option<[u8; 32]>) -> Result<T>,
    ) -> Result<T> {
        self.tx(|tx| {
            let enabled: bool = tx
                .query_row(
                    "SELECT enabled FROM pools WHERE id=?1 AND certificate_hash=?2",
                    params![pool.to_string(), certificate],
                    |row| row.get(0),
                )
                .optional()?
                .context("Agent certificate is not registered for this resource pool")?;
            let mut service = load_service(tx, service_id)?;
            let operation = load_operation(tx, operation_id)?;
            ensure!(
                operation.id == operation_id
                    && operation.claimed
                    && operation.phase == Phase::Running
                    && operation.service_id == service_id
                    && operation.revision == service.revision
                    && matches!(operation.action, Action::Start | Action::Restart)
                    && service.pool_id == Some(pool)
                    && (enabled || service.actr_id.is_some()),
                "Service task is no longer claimable"
            );
            ensure!(
                check_dependencies(tx, &mut service)?.is_some(),
                "Service dependencies are no longer ready"
            );
            let task: String = tx.query_row(
                "SELECT task FROM operations WHERE id=?1",
                [operation_id.to_string()],
                |row| row.get(0),
            )?;
            let task: Task = serde_json::from_str(&task)?;
            ensure!(
                task.agent_redeems_invite
                    && current_task_matches(&task, &operation, &service, pool),
                "Service invitation task differs from the current operation"
            );
            let local_manifest = if direct_deployment::fresh_test_pool(tx, pool)?.is_some() {
                let approval = direct_deployment::approved_dispatch(tx, &service, &task)?
                    .context("no current direct deployment approval for this invitation")?;
                Some(approval.deployment.manifest)
            } else {
                let local_manifest = Self::verified_local_selection(tx, &service, audience)?
                    .map(|release| {
                        ensure!(
                            task.deployment.package_ref.as_deref()
                                == Some(release.package_ref.as_str())
                                && serde_json::to_value(&task.deployment.package)?
                                    == serde_json::to_value(&release.package)?,
                            "Service task differs from the approved local release"
                        );
                        actr_protocol::verifier::decode_digest(&release.manifest_sha256)
                            .context("invalid local manifest commitment")
                    })
                    .transpose()?;
                match local_manifest {
                    Some(hash) => Some(hash),
                    None => prepositioned::for_task(tx, pool, &task.deployment)?
                        .map(|r| r.metadata.manifest_digest()),
                }
            };
            run(task, local_manifest)
        })
    }

    pub fn pending_retirement(&self) -> Result<Vec<(Service, Operation)>> {
        self.tx(|tx| {
            let mut query = tx.prepare(
                "SELECT document FROM operations
                 WHERE json_extract(document, '$.action') = 'delete'
                   AND json_extract(document, '$.phase') = 'running'
                 ORDER BY rowid",
            )?;
            let rows = query.query_map([], |row| row.get::<_, String>(0))?;
            let mut pending = Vec::new();
            for row in rows {
                let operation: Operation = serde_json::from_str(&row?)?;
                let service = load_service(tx, operation.service_id)?;
                if service.state == "retiring" {
                    pending.push((service, operation));
                }
            }
            Ok(pending)
        })
    }

    pub fn retired(&self, mut operation: Operation) -> Result<()> {
        self.tx(|tx| {
            let mut service = load_service(tx, operation.service_id)?;
            ensure!(
                service.revision == operation.revision && service.state == "retiring",
                "stale retirement operation"
            );
            if operation.cancel_deployment {
                finish_service_cancellation(tx, &mut service)?;
            } else {
                fresh_vm::release(tx, service.id)?;
                service.mark_deleted();
                tx.execute(
                    "DELETE FROM fixed_pool_services WHERE service_id=?1",
                    [service.id.to_string()],
                )?;
            }
            tx.execute(
                "DELETE FROM service_credentials WHERE service_id=?1",
                [service.id.to_string()],
            )?;
            operation.phase = Phase::Succeeded;
            operation.detail = if service.agent_redeems_invite() {
                "Service resources cleared and identity revoked"
            } else {
                "Service data reclaimed and Realm retired"
            }
            .into();
            save_service(tx, &service)?;
            save_operation(tx, &operation)
        })
    }

    pub(crate) fn should_retire_realm(
        &self,
        service: &Service,
        operation: &Operation,
    ) -> Result<bool> {
        self.tx(|tx| Ok(!operation.cancel_deployment && !realm_has_other_services(tx, service)?))
    }
}

fn recent(last_seen: u64) -> bool {
    last_seen != 0 && now().saturating_sub(last_seen) <= POOL_TIMEOUT_SECONDS
}

fn inline_bindings(
    tx: &Transaction<'_>,
    operation: Uuid,
    fingerprint: &str,
) -> Result<Option<InlineBindings>> {
    ensure!(
        request(tx, &format!("application-canceled:{operation}"), "canceled")?.is_none(),
        "Application deployment was canceled"
    );
    request(tx, &format!("inline:{operation}"), fingerprint)?
        .map(|json| serde_json::from_str(&json).context("invalid inline Service bindings"))
        .transpose()
}

/// Expiry hides an unbound inline Service from inventory and capacity accounting.
/// Only the original operation may reacquire its stored placement, before the
/// usual read path projects expired Services as deleted. The caller's write
/// transaction rolls the entire batch back if any pool or grant is unavailable.
fn recover_inline_leases(
    store: &Store,
    tx: &Transaction<'_>,
    operation: Uuid,
    at: u64,
) -> Result<()> {
    let mut query = tx.prepare(
        "SELECT document FROM services
         WHERE json_extract(document,'$.inline_operation')=?1
           AND json_extract(document,'$.lease_id')=?1
           AND json_extract(document,'$.state')='application_reserved'
           AND json_extract(document,'$.lease_until') <= ?2",
    )?;
    let expired = query
        .query_map(params![operation.to_string(), at], |row| {
            row.get::<_, String>(0)
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    for raw in expired {
        let mut service: Service = serde_json::from_str(&raw)?;
        let pool = service
            .pool_id
            .context("Inline Service has no resource pool")?;
        store.check_workload_config(&service)?;
        check_pool(tx, pool, &service).map_err(|cause| {
            if cause.is::<PlacementUnavailable>() {
                cause.context(InlineCapacityUnavailable)
            } else {
                cause
            }
        })?;
        service.lease_until = Some(at + LEASE_SECONDS);
        // Count this debit when checking the next Service on the same pool.
        save_service(tx, &service)?;
    }
    Ok(())
}

fn reserve_application_services(
    store: &Store,
    tx: &Transaction<'_>,
    operation: Uuid,
    services: &[ApplicationService],
    hold: ApplicationHold,
) -> Result<()> {
    ensure!(
        request(tx, &format!("application-canceled:{operation}"), "canceled")?.is_none(),
        "Application deployment was canceled"
    );
    let now = now();
    // Admin recovery replays the frozen Service IDs without the inline request.
    if matches!(hold, ApplicationHold::Binding) {
        recover_inline_leases(store, tx, operation, now)?;
    }
    let held: usize = tx.query_row(
        "SELECT count(*) FROM services
         WHERE json_extract(document, '$.state') = 'application_reserved'
             AND json_extract(document, '$.lease_id') = ?1
             AND (json_extract(document, '$.lease_until') IS NULL
                  OR json_extract(document, '$.lease_until') > ?2)",
        params![operation.to_string(), now],
        |row| row.get(0),
    )?;
    let placements = services
        .iter()
        .map(|placement| {
            let service = load_service_at(tx, placement.id, now)?;
            ensure!(
                service.package.service.sha256 == placement.artifact.sha256
                    && service.package.service.actor_type == placement.artifact.actor_type,
                "prepared Service does not match the current template"
            );
            Ok(service)
        })
        .collect::<Result<Vec<_>>>()?;
    let distinct = placements
        .iter()
        .map(|service| service.id)
        .collect::<std::collections::BTreeSet<_>>();
    ensure!(
        distinct.len() == placements.len(),
        "duplicate prepared Service"
    );
    if held > 0 {
        ensure!(
            held == placements.len()
                && placements.iter().all(|service| {
                    service.state == "application_reserved"
                        && service.lease_id == Some(operation)
                        && service.pool_id.is_some()
                }),
            "operation already holds a different Application reservation"
        );
    }
    for mut service in placements {
        let pool = service.pool_id.ok_or_else(|| {
            PlacementUnavailable(format!(
                "Prepared Service {} needs a resource pool",
                service.name
            ))
        })?;
        if held == 0 {
            if service.state != "available" || service.deployment.is_some() {
                return Err(PlacementUnavailable(format!(
                    "Prepared Service {} is no longer available",
                    service.name
                ))
                .into());
            }
            check_pool(tx, pool, &service)?;
        } else {
            // A held placement keeps its original budget, but must still own the slot.
            check_pool_assignment(tx, pool, service.id)?;
        }
        // Recheck even when promoting or replaying a reservation. Dispatch of an
        // already published binding must still reach per-Service reconciliation.
        let bound = held > 0 && service.lease_until.is_none();
        if !bound || !matches!(hold, ApplicationHold::Dispatch) {
            store.check_workload_config(&service)?;
        }
        service.state = "application_reserved".into();
        service.lease_id = Some(operation);
        // A binding can already have a published Realm, so a reservation replay
        // must preserve it. Only explicit cancellation or dispatch consumes it.
        service.lease_until = match hold {
            ApplicationHold::Binding | ApplicationHold::Dispatch => None,
            ApplicationHold::Reservation if held == 0 || service.lease_until.is_some() => {
                Some(now + LEASE_SECONDS)
            }
            ApplicationHold::Reservation => None,
        };
        save_service(tx, &service)?;
    }
    Ok(())
}

fn application_placements(
    tx: &Transaction<'_>,
    operation: Uuid,
    services: &[Uuid],
) -> Result<BTreeMap<Uuid, Uuid>> {
    let mut placements = BTreeMap::new();
    for id in services {
        let service = load_service(tx, *id)?;
        ensure!(
            service.state == "application_reserved" && service.lease_id == Some(operation),
            "Application does not hold the selected prepared Service"
        );
        ensure!(
            service.lease_until.is_none(),
            "Application binding is not durable"
        );
        let pool = service
            .pool_id
            .context("Prepared Service has no resource pool")?;
        ensure!(
            placements.insert(*id, pool).is_none(),
            "duplicate prepared Service"
        );
    }
    let held: usize = tx.query_row(
        "SELECT count(*) FROM services WHERE json_extract(document, '$.state') = 'application_reserved' AND json_extract(document, '$.lease_id') = ?1",
        [operation.to_string()],
        |row| row.get(0),
    )?;
    ensure!(
        held == placements.len(),
        "Application holds a different set of Services"
    );
    Ok(placements)
}

fn validate_resources(resources: Resources) -> Result<()> {
    ensure!(
        resources.cpu_millis > 0 && resources.memory_bytes > 0 && resources.storage_bytes > 0,
        "CPU, memory and storage budgets must be positive"
    );
    Ok(())
}

// Return whether this placement exclusively owns the whole VM.
fn check_pool_assignment(tx: &Transaction<'_>, pool: Uuid, service: Uuid) -> Result<bool> {
    ensure!(
        Store::fixed_pool_services_allow(tx, pool, service)?,
        "resource pool is dedicated to another Service"
    );
    let fresh = fresh_vm::managed(tx, pool)?;
    if fresh && fresh_vm::occupant(tx, pool, Some(service))?.is_some() {
        return Err(PlacementUnavailable(
            "Confidential VM already assigned to another Service".into(),
        )
        .into());
    }
    Ok(fresh)
}

fn check_pool(tx: &Transaction<'_>, pool: Uuid, selected: &Service) -> Result<()> {
    let exclusive = check_pool_assignment(tx, pool, selected.id)?;
    let (enabled, capacity, last_seen): (bool, String, u64) = tx
        .query_row(
            "SELECT enabled,capacity,last_seen FROM pools WHERE id=?1",
            [pool.to_string()],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .optional()?
        .context("unknown resource pool")?;
    let capacity: Capacity = serde_json::from_str(&capacity)?;
    if !enabled || !recent(last_seen) {
        return Err(PlacementUnavailable("Resource pool is disabled or offline".into()).into());
    }
    if !capacity.profiles.contains(&selected.package.profile) {
        return Err(PlacementUnavailable(
            "Resource pool does not support the Workload Profile".into(),
        )
        .into());
    }
    if capacity.backend == crate::protocol::Backend::Kubernetes && capacity.storage_class.is_none()
    {
        return Err(
            PlacementUnavailable("Resource pool has no configured StorageClass".into()).into(),
        );
    }
    let mut allocated = Resources::default();
    if !exclusive {
        let mut query = tx.prepare("SELECT document FROM services WHERE id <> ?1")?;
        let rows = query.query_map([selected.id.to_string()], |row| row.get::<_, String>(0))?;
        let needs_gpu = prepositioned::standard_gpu(tx, pool, &selected.package.service.sha256)?;
        for row in rows {
            let mut service: Service = serde_json::from_str(&row?)?;
            expire(&mut service);
            if service.pool_id == Some(pool) && service.state != "deleted" {
                if needs_gpu
                    && prepositioned::standard_gpu(tx, pool, &service.package.service.sha256)?
                {
                    return Err(PlacementUnavailable(
                        "dedicated standard GPU slot already reserved".into(),
                    )
                    .into());
                }
                allocated.reserve(service.resources());
            }
        }
    }
    let available = Resources::from_capacity(&capacity).remaining(allocated);
    let shortfall = selected.resources().remaining(available);
    if shortfall != Resources::default() {
        return Err(PlacementUnavailable(format!(
            "Resource pool capacity shortfall for {} (CPU: {}m, memory: {} MiB, storage: {} MiB)",
            selected.name,
            shortfall.cpu_millis,
            shortfall.memory_bytes.div_ceil(1024 * 1024),
            shortfall.storage_bytes.div_ceil(1024 * 1024),
        ))
        .into());
    }
    Ok(())
}

fn request(tx: &Transaction<'_>, key: &str, fingerprint: &str) -> Result<Option<String>> {
    let stored: Option<(String, String)> = tx
        .query_row(
            "SELECT fingerprint,result FROM requests WHERE request_key=?1",
            [key],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?;
    if let Some((prior, result)) = stored {
        ensure!(
            prior == fingerprint,
            "idempotency key was used for a different request"
        );
        return Ok(Some(result));
    }
    Ok(None)
}

fn insert_service(tx: &Transaction<'_>, package: Package, name: String) -> Result<Service> {
    insert_service_with_id(tx, package, name, Uuid::new_v4())
}

fn insert_service_with_id(
    tx: &Transaction<'_>,
    package: Package,
    name: String,
    id: Uuid,
) -> Result<Service> {
    ensure!(!id.is_nil(), "invalid service identity");
    let service = Service {
        id,
        inline_operation: None,
        name,
        prepared_resources: Some(Resources::for_profile(&package.profile)),
        workload_config: None,
        package,
        state: "available".into(),
        pool_id: None,
        lease_id: None,
        lease_until: None,
        actr_id: None,
        realm: None,
        revision: 0,
        deployment: None,
        dependency_detail: None,
        observed: None,
        application: None,
    };
    tx.execute(
        "INSERT INTO services VALUES (?1,?2)",
        params![service.id.to_string(), serde_json::to_string(&service)?],
    )?;
    Ok(service)
}

fn initialize_service(
    tx: &Transaction<'_>,
    service: &mut Service,
    prefix: &str,
    domain: &str,
    open: bool,
) -> Result<Operation> {
    // Pool-local approvals do not authorize an ASP-created Profile. Such a
    // Service is prepared independently, then started under a signed Application.
    ensure!(
        Store::verified_local_selection(tx, service, "")?.is_none(),
        "local releases require a signed managed Application"
    );
    ensure!(
        service.package.front.is_some(),
        "select a matching Front before standalone initialization"
    );
    check_pool(
        tx,
        service.pool_id.context("Service has no resource pool")?,
        service,
    )?;
    service.realm = Some(format!("{prefix}-{}@{domain}", service.id.simple()));
    schedule_initialization(tx, service, Uuid::new_v4(), open)
}

fn schedule_initialization(
    tx: &Transaction<'_>,
    service: &mut Service,
    operation_id: Uuid,
    open: bool,
) -> Result<Operation> {
    service.lease_id = None;
    service.lease_until = None;
    let mut operation = begin_operation_with_id(tx, service, Action::Start, operation_id)?;
    let seed = (!service.agent_redeems_invite()).then(|| {
        let mut seed = [0u8; 32];
        seed[..16].copy_from_slice(Uuid::new_v4().as_bytes());
        seed[16..].copy_from_slice(Uuid::new_v4().as_bytes());
        seed
    });
    tx.execute(
        "INSERT INTO service_credentials (service_id,key_seed) VALUES (?1,?2)",
        params![
            service.id.to_string(),
            seed.as_ref().map(|seed| seed.as_slice())
        ],
    )?;
    operation.needs_realm = true;
    operation.detail = if open { "open" } else { "invite-only" }.into();
    save_operation(tx, &operation)?;
    Ok(operation)
}

fn remember(tx: &Transaction<'_>, key: &str, fingerprint: &str, id: Uuid) -> Result<()> {
    tx.execute(
        "INSERT INTO requests VALUES (?1,?2,?3)",
        params![key, fingerprint, id.to_string()],
    )?;
    Ok(())
}

fn current_task_matches(task: &Task, operation: &Operation, service: &Service, pool: Uuid) -> bool {
    task.pool_id == pool
        && service.pool_id == Some(pool)
        && task.service_id == service.id
        && task.service_id == operation.service_id
        && task.operation_id == operation.id
        && task.revision == service.revision
        && task.revision == operation.revision
        && task.action == operation.action
}

#[allow(clippy::too_many_arguments)]
fn claim_next_task(
    tx: &Transaction<'_>,
    pool: Uuid,
    enabled: bool,
    invite_capable: bool,
    direct_capable: bool,
    mut offer_invite: impl FnMut(&Task) -> Result<ServiceAdmission>,
    prepare_config: impl Fn(&Service) -> Result<PreparedConfig>,
    grant: impl Fn(&Transaction<'_>, &Service, &mut Deployment) -> Result<()>,
) -> Result<Option<DeliveredTask>> {
    let fresh_test_pool = direct_deployment::fresh_test_pool(tx, pool)?;
    let authorization: Option<String> = tx
        .query_row(
            "SELECT document FROM pool_authorizations WHERE pool_id=?1",
            [pool.to_string()],
            |row| row.get(0),
        )
        .optional()?;
    let mut query = tx.prepare(
        "SELECT document,task FROM operations
         WHERE task IS NOT NULL
           AND json_extract(document, '$.phase') IN
               ('queued', 'waiting_for_agent', 'waiting_for_invite', 'running')
         ORDER BY rowid",
    )?;
    let rows = query.query_map([], |row| {
        Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
    })?;
    let mut waiting = Vec::new();
    let mut failed = Vec::new();
    let mut delivery = None;
    for row in rows {
        let (document, task) = row?;
        let mut operation: Operation = serde_json::from_str(&document)?;
        let mut task: Task = serde_json::from_str(&task)?;
        if task.pool_id != pool || (task.agent_redeems_invite && !invite_capable) {
            continue;
        }
        let mut service = load_service(tx, task.service_id)?;
        if !current_task_matches(&task, &operation, &service, pool) {
            continue;
        }
        let starts_workload = matches!(task.action, Action::Start | Action::Restart);
        if starts_workload && !Store::fixed_pool_services_allow(tx, pool, service.id)? {
            if !operation.claimed {
                failed.push((
                    service,
                    operation,
                    "resource pool is dedicated to another Service".into(),
                ));
            }
            continue;
        }
        let fixed = Store::has_fixed_placement(tx, service.id)?;
        let mut direct = None;
        if starts_workload && let Some(binding) = &fresh_test_pool {
            ensure!(
                authorization.is_none() && !fixed,
                "fresh pool has legacy authorization"
            );
            if task.service_id != binding.service_id {
                if !operation.claimed {
                    failed.push((
                        service,
                        operation,
                        "Confidential VM assigned to another Service".into(),
                    ));
                }
                continue;
            }
            if !enabled || !direct_capable {
                continue;
            }
            if !fresh_vm::ready(tx, pool, Some(task.service_id))? {
                continue;
            }
            direct = match direct_deployment::approved_dispatch(tx, &service, &task) {
                Ok(approval) => approval,
                Err(error) => {
                    let detail = format!("Direct deployment approval check failed: {error}");
                    if !operation.claimed
                        && (operation.phase != Phase::WaitingForAgent || operation.detail != detail)
                    {
                        operation.phase = Phase::WaitingForAgent;
                        operation.detail = detail;
                        waiting.push(operation);
                    }
                    continue;
                }
            };
            if direct.is_none() {
                if !operation.claimed
                    && (operation.phase != Phase::WaitingForAgent
                        || operation.detail != "Waiting for direct deployment approval")
                {
                    operation.phase = Phase::WaitingForAgent;
                    operation.detail = "Waiting for direct deployment approval".into();
                    waiting.push(operation);
                }
                continue;
            }
        }
        if starts_workload && direct_capable && fresh_test_pool.is_none() {
            if !operation.claimed
                && (operation.phase != Phase::WaitingForAgent
                    || operation.detail != "Waiting for fresh test pool registration")
            {
                operation.phase = Phase::WaitingForAgent;
                operation.detail = "Waiting for fresh test pool registration".into();
                waiting.push(operation);
            }
            continue;
        }
        if !enabled {
            if (fixed && starts_workload)
                || (!fixed && service.actr_id.is_none() && task.action != Action::Delete)
            {
                continue;
            }
        }
        if starts_workload
            && fresh_test_pool.is_none()
            && (fixed || authorization.is_some())
            && !authorization.as_deref().is_some_and(|encoded| {
                serde_json::from_str::<asp_protocol::authorization::PoolAuthorization>(encoded)
                    .is_ok_and(|approved| {
                        approved.valid_transport() && approved.matches_start(&task)
                    })
            })
        {
            if !operation.claimed
                && (operation.phase != Phase::WaitingForAgent
                    || operation.detail != "Waiting for a matching workload authorization")
            {
                operation.phase = Phase::WaitingForAgent;
                operation.detail = "Waiting for a matching workload authorization".into();
                waiting.push(operation);
            }
            continue;
        }
        if starts_workload && check_dependencies(tx, &mut service)?.is_none() {
            continue;
        }

        let workload_config = if starts_workload {
            match prepare_config(&service) {
                Ok(config) => Some(config),
                Err(error) => {
                    failed.push((service, operation, error.to_string()));
                    continue;
                }
            }
        } else {
            None
        };

        // Check the current invitation under the lock that protects this task
        // revision. A parked task becomes claimable once the Owner's new code
        // is visible here, including after an ASP restart.
        let service_admission = if starts_workload && task.agent_redeems_invite {
            let admission = offer_invite(&task)?;
            if matches!(admission, ServiceAdmission::AwaitingInvite) {
                if operation.phase != Phase::WaitingForInvite {
                    operation.phase = Phase::WaitingForInvite;
                    operation.detail = "Waiting for an Owner invitation".into();
                    waiting.push(operation);
                }
                continue;
            }
            Some(admission)
        } else {
            None
        };
        if let Some(config) = workload_config {
            task.deployment.workload_config = config.values;
            task.deployment.http_terminals = config.terminals;
            let granted = match direct.as_ref() {
                Some(approval) if approval.matches_task(&task) => Ok(()),
                Some(_) => Err(anyhow::anyhow!(
                    "prepared task differs from the approved direct placement"
                )),
                None => grant(tx, &service, &mut task.deployment),
            };
            if let Err(error) = granted {
                failed.push((service, operation, error.to_string()));
                continue;
            }
        }
        if operation.phase == Phase::WaitingForInvite {
            operation.detail = "Agent claimed the task".into();
        }
        operation.phase = Phase::Running;
        operation.claimed = true;
        save_operation(tx, &operation)?;
        delivery = Some(DeliveredTask {
            task,
            service_admission,
            direct_deployment: direct,
        });
        break;
    }
    // Persist the rejected and parked tasks once the cursor has stopped reading operations.
    for (mut service, mut operation, reason) in failed {
        fail_agent_task(tx, &mut service, &mut operation, &reason)?;
    }
    for operation in waiting {
        save_operation(tx, &operation)?;
    }
    Ok(delivery)
}

fn load_service(tx: &Transaction<'_>, id: Uuid) -> Result<Service> {
    load_service_at(tx, id, now())
}

fn load_service_at(tx: &Transaction<'_>, id: Uuid, at: u64) -> Result<Service> {
    let raw: String = tx
        .query_row(
            "SELECT document FROM services WHERE id=?1",
            [id.to_string()],
            |row| row.get(0),
        )
        .optional()?
        .context("unknown Service")?;
    let mut service = serde_json::from_str(&raw)?;
    expire_at(&mut service, at);
    Ok(service)
}

fn expire(service: &mut Service) {
    expire_at(service, now());
}

fn expire_at(service: &mut Service, at: u64) {
    if service.lease_until.is_some_and(|deadline| deadline <= at)
        && matches!(service.state.as_str(), "reserved" | "application_reserved")
    {
        if service.inline_operation.is_some() {
            service.mark_deleted();
            service.pool_id = None;
        } else {
            service.state = "available".into();
        }
        service.lease_id = None;
        service.lease_until = None;
    }
}

fn save_service(tx: &Transaction<'_>, service: &Service) -> Result<()> {
    tx.execute(
        "UPDATE services SET document=?2 WHERE id=?1",
        params![service.id.to_string(), serde_json::to_string(service)?],
    )?;
    Ok(())
}

fn load_operation(tx: &Transaction<'_>, id: Uuid) -> Result<Operation> {
    let raw: String = tx
        .query_row(
            "SELECT document FROM operations WHERE id=?1",
            [id.to_string()],
            |row| row.get(0),
        )
        .optional()?
        .context("unknown Operation")?;
    Ok(serde_json::from_str(&raw)?)
}

fn latest_service_operation(tx: &Transaction<'_>, service_id: Uuid) -> Result<Operation> {
    let raw: String = tx.query_row(
        "SELECT document FROM operations WHERE service_id=?1 ORDER BY rowid DESC LIMIT 1",
        [service_id.to_string()],
        |row| row.get(0),
    )?;
    Ok(serde_json::from_str(&raw)?)
}

fn cancel_operation(tx: &Transaction<'_>, mut operation: Operation, detail: &str) -> Result<()> {
    operation.phase = Phase::Canceled;
    operation.detail = detail.into();
    tx.execute(
        "UPDATE operations SET document=?2, task=NULL WHERE id=?1",
        params![operation.id.to_string(), serde_json::to_string(&operation)?],
    )?;
    Ok(())
}

fn save_operation(tx: &Transaction<'_>, operation: &Operation) -> Result<()> {
    tx.execute(
        "UPDATE operations SET document=?2 WHERE id=?1",
        params![operation.id.to_string(), serde_json::to_string(operation)?],
    )?;
    Ok(())
}

fn begin_operation(
    tx: &Transaction<'_>,
    service: &mut Service,
    action: Action,
) -> Result<Operation> {
    begin_operation_with_id(tx, service, action, Uuid::new_v4())
}

fn begin_operation_with_id(
    tx: &Transaction<'_>,
    service: &mut Service,
    action: Action,
    id: Uuid,
) -> Result<Operation> {
    let from_stopped =
        service.state == "stopped" && matches!(action, Action::Start | Action::Restart);
    service.revision += 1;
    service.state = "pending".into();
    service.dependency_detail = None;
    let operation = Operation {
        id,
        service_id: service.id,
        revision: service.revision,
        action,
        phase: Phase::Queued,
        from_stopped,
        detail: String::new(),
        needs_realm: false,
        claimed: false,
        cancel_deployment: false,
    };
    save_service(tx, service)?;
    tx.execute(
        "INSERT INTO operations (id,service_id,document) VALUES (?1,?2,?3)",
        params![
            operation.id.to_string(),
            service.id.to_string(),
            serde_json::to_string(&operation)?
        ],
    )?;
    Ok(operation)
}

fn queue(tx: &Transaction<'_>, service: &Service, operation: &Operation) -> Result<()> {
    let realm_client: Option<String> = tx.query_row(
        "SELECT realm_client FROM service_credentials WHERE service_id=?1",
        [service.id.to_string()],
        |row| row.get(0),
    )?;
    let task = Task {
        operation_id: operation.id,
        pool_id: service.pool_id.context("Service has no resource pool")?,
        service_id: service.id,
        revision: service.revision,
        action: operation.action,
        deployment: service
            .deployment
            .clone()
            .context("Service has no deployment")?,
        realm_client: realm_client
            .map(|value| serde_json::from_str(&value))
            .transpose()?,
        agent_redeems_invite: service.agent_redeems_invite(),
    };
    tx.execute(
        "UPDATE operations SET document=?2,task=?3 WHERE id=?1",
        params![
            operation.id.to_string(),
            serde_json::to_string(operation)?,
            serde_json::to_string(&task)?
        ],
    )?;
    Ok(())
}

fn apply_observation(
    tx: &Transaction<'_>,
    pool: Uuid,
    observation: &WorkloadObservation,
    received_at: u64,
) -> Result<()> {
    let raw: Option<String> = tx
        .query_row(
            "SELECT document FROM services WHERE id=?1",
            [observation.service_id.to_string()],
            |row| row.get(0),
        )
        .optional()?;
    let Some(raw) = raw else { return Ok(()) };
    let mut service: Service = serde_json::from_str(&raw)?;
    if service.pool_id == Some(pool)
        && service.deployment.is_some()
        && service.revision == observation.revision
        && matches!(service.state.as_str(), "pending" | "running")
    {
        let mut sample = observation.clone();
        sample.reason = sample
            .reason
            .map(|reason| reason.chars().take(200).collect());
        service.observed = Some(ObservedWorkload {
            sample,
            received_at,
        });
        save_service(tx, &service)?;
    }
    Ok(())
}

fn check_dependencies(
    tx: &Transaction<'_>,
    service: &mut Service,
) -> Result<Option<DependencyBindings>> {
    let mut bindings = BTreeMap::new();
    let mut waiting = None;
    let mut blocked = None;
    if let Some(app) = &service.application {
        for (alias, id) in &app.dependencies {
            let dependency = load_service(tx, *id)?;
            if dependency.realm != service.realm {
                blocked = Some(format!(
                    "Dependency {} belongs to another Realm",
                    dependency.name
                ));
                break;
            }
            if matches!(
                dependency.state.as_str(),
                "failed"
                    | "blocked"
                    | "stopped"
                    | "deleted"
                    | "retiring"
                    | "canceling"
                    | "cancel_failed"
                    | "canceled"
            ) {
                blocked = Some(format!(
                    "Dependency {} is {}",
                    dependency.name, dependency.state
                ));
                break;
            }
            if dependency.state == "running" {
                let (health, reason, _) = dependency.workload_health(now());
                match (health, dependency.actr_id) {
                    (WorkloadHealth::NotReady, _) => {
                        let detail = format!("Dependency {} is not ready", dependency.name);
                        blocked = Some(match reason {
                            Some(reason) => format!("{detail}: {reason}"),
                            None => detail,
                        });
                        break;
                    }
                    (WorkloadHealth::Unknown, _) => {
                        waiting.get_or_insert_with(|| {
                            format!(
                                "Waiting for health information about dependency {}",
                                dependency.name
                            )
                        });
                        continue;
                    }
                    (WorkloadHealth::Ready, Some(actor)) => {
                        bindings.insert(
                            alias.clone(),
                            actr_protocol::managed_egress::ManagedActrBinding {
                                target: actor,
                                package_sha256: dependency.package.service.sha256,
                                actr_type: dependency.package.service.actor_type,
                            },
                        );
                        continue;
                    }
                    (WorkloadHealth::Ready, None) => {}
                }
            }
            waiting.get_or_insert_with(|| {
                format!("Waiting for dependency {} to become ready", dependency.name)
            });
        }
    }
    let blocked_state = blocked.is_some();
    let detail = blocked.or(waiting);
    if matches!(service.state.as_str(), "pending" | "blocked") {
        let state = if blocked_state { "blocked" } else { "pending" };
        if service.state != state || service.dependency_detail != detail {
            service.state = state.into();
            service.dependency_detail = detail.clone();
            save_service(tx, service)?;
        }
    }
    Ok(detail.is_none().then_some(bindings))
}

fn finish_service_cancellation(tx: &Transaction<'_>, service: &mut Service) -> Result<()> {
    fresh_vm::release(tx, service.id)?;
    tx.execute(
        "DELETE FROM service_credentials WHERE service_id=?1",
        [service.id.to_string()],
    )?;
    service.workload_config = None;
    service.state = "canceled".into();
    service.pool_id = None;
    service.deployment = None;
    service.dependency_detail = None;
    service.observed = None;
    Ok(())
}

// Clear a failed task so it cannot prevent the Agent from receiving later tasks.
fn fail_agent_task(
    tx: &Transaction<'_>,
    service: &mut Service,
    operation: &mut Operation,
    reason: &str,
) -> Result<()> {
    operation.phase = Phase::Failed;
    operation.detail = reason.into();
    service.state = if operation.cancel_deployment {
        "cancel_failed"
    } else if operation.from_stopped && !operation.claimed {
        "stopped"
    } else {
        "failed"
    }
    .into();
    service.observed = None;
    tx.execute(
        "UPDATE operations SET task=NULL WHERE id=?1",
        [operation.id.to_string()],
    )?;
    save_service(tx, service)?;
    save_operation(tx, operation)
}

fn apply_report(tx: &Transaction<'_>, pool: Uuid, report: &Report) -> Result<()> {
    let mut operation = load_operation(tx, report.operation_id)?;
    let mut service = load_service(tx, report.service_id)?;
    ensure!(
        operation.service_id == service.id && operation.revision == report.revision,
        "Agent report does not match the assigned task"
    );
    if service.revision != report.revision
        || matches!(
            operation.phase,
            Phase::Succeeded | Phase::Failed | Phase::Canceled
        )
        || service.state == "retiring"
    {
        return Ok(());
    }
    ensure!(
        service.pool_id == Some(pool),
        "Agent report does not match the assigned pool"
    );
    // A delayed report from an earlier delivery must not requeue a task
    // that was parked before the Agent redeemed its invitation.
    if operation.phase == Phase::WaitingForInvite {
        return Ok(());
    }
    ensure!(
        operation.claimed
            && operation.phase == Phase::Running
            && !operation.needs_realm
            && service.deployment.is_some(),
        "Agent reported on an unclaimed or unprovisioned operation"
    );
    if !matches!(
        report.phase,
        Phase::Succeeded | Phase::Failed | Phase::Running
    ) {
        return fail_agent_task(
            tx,
            &mut service,
            &mut operation,
            "invalid operation report phase",
        );
    }
    if report.detail.len() > 4096 {
        return fail_agent_task(
            tx,
            &mut service,
            &mut operation,
            "Agent report exceeds detail size limit",
        );
    }
    if report.phase == Phase::Succeeded
        && matches!(operation.action, Action::Start | Action::Restart)
        && report.actr_id.is_none()
    {
        return fail_agent_task(
            tx,
            &mut service,
            &mut operation,
            "running Service report has no ActrId",
        );
    }
    if let Some(actr_id) = &report.actr_id {
        let Ok(reported) = actr_protocol::ActrId::from_string_repr(actr_id) else {
            return fail_agent_task(
                tx,
                &mut service,
                &mut operation,
                "Agent reported an invalid ActrId",
            );
        };
        if service.realm.as_deref() != Some(reported.realm.as_str()) {
            return fail_agent_task(
                tx,
                &mut service,
                &mut operation,
                "Agent reported an ActrId from another Realm",
            );
        }
        if service
            .actr_id
            .as_ref()
            .is_some_and(|existing| existing != actr_id)
        {
            return fail_agent_task(
                tx,
                &mut service,
                &mut operation,
                "Agent reported a different ActrId",
            );
        }
        service.actr_id = Some(actr_id.clone());
    }
    operation.detail = report.detail.clone();
    operation.phase = report.phase;
    if matches!(report.phase, Phase::Failed | Phase::Succeeded) {
        tx.execute(
            "UPDATE operations SET task=NULL WHERE id=?1",
            [operation.id.to_string()],
        )?;
    }
    if report.phase == Phase::Failed {
        service.state = if operation.cancel_deployment {
            "cancel_failed"
        } else {
            "failed"
        }
        .into();
    } else if report.phase == Phase::Succeeded
        && operation.action == Action::Delete
        && service.agent_redeems_invite()
    {
        service.state = "retiring".into();
        operation.phase = Phase::Running;
        operation.detail = "Service resources cleared; revoking identity".into();
    } else if report.phase == Phase::Succeeded && operation.cancel_deployment {
        finish_service_cancellation(tx, &mut service)?;
        operation.detail = "Deployment canceled and reservation released".into();
    } else if report.phase == Phase::Succeeded {
        match operation.action {
            Action::Start | Action::Restart => {
                service.state = "running".into();
                service.observed = service.observed.filter(|observation| {
                    observation.sample.revision == service.revision
                        && observation.sample.health == WorkloadHealth::Ready
                });
            }
            Action::Stop => service.state = "stopped".into(),
            Action::Delete if realm_has_other_services(tx, &service)? => {
                tx.execute(
                    "DELETE FROM fixed_pool_services WHERE service_id=?1",
                    [service.id.to_string()],
                )?;
                tx.execute(
                    "DELETE FROM service_credentials WHERE service_id=?1",
                    [service.id.to_string()],
                )?;
                operation.detail = "Service resources cleared".into();
                fresh_vm::release(tx, service.id)?;
                service.mark_deleted();
            }
            Action::Delete => {
                service.pool_id = None;
                service.lease_id = None;
                service.lease_until = None;
                operation.phase = Phase::Running;
                operation.detail = "Service resources cleared; retiring Realm".into();
                service.state = "retiring".into();
            }
        }
    }
    save_service(tx, &service)?;
    save_operation(tx, &operation)
}

fn realm_has_other_services(tx: &Transaction<'_>, service: &Service) -> Result<bool> {
    Ok(tx.query_row(
        "SELECT EXISTS(
            SELECT 1 FROM services WHERE id != ?1
                AND json_extract(document, '$.realm') = ?2
                AND json_extract(document, '$.state') NOT IN ('deleted', 'canceled')
        )",
        params![service.id.to_string(), service.realm],
        |row| row.get(0),
    )?)
}

fn authenticated_pool_key(db: &Connection, pool: Uuid) -> Result<[u8; 32]> {
    let key: Vec<u8> = db
        .query_row(
            "SELECT spki_sha256 FROM pool_agent_keys JOIN pools ON pools.id=pool_agent_keys.pool_id
             WHERE pools.id=?1 AND pools.enabled=1 AND pools.certificate_hash=pool_agent_keys.certificate_hash",
            [pool.to_string()],
            |row| row.get(0),
        )
        .optional()?
        .context("resource pool has no current authenticated Agent key")?;
    let digest: [u8; 32] = key.try_into().ok().context("invalid Agent key digest")?;
    ensure!(digest != [0; 32], "missing authenticated Agent key");
    Ok(digest)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::{Artifact, Backend, StartPublished};

    #[test]
    fn read_only_verifier_observes_current_pool_updates_without_writing() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("asp.db");
        assert!(Store::open_read_only(&path).is_err());
        let writer = Store::open(&path)?;
        let pool = Uuid::new_v4();
        let capacity = Capacity {
            backend: Backend::Vm,
            architecture: "x86_64".into(),
            cpu_millis: 1,
            memory_bytes: 1,
            storage_bytes: 0,
            profiles: vec![],
            storage_class: None,
            kubernetes: None,
        };
        writer.tx(|tx| {
            tx.execute(
                "INSERT INTO pools (id,name,certificate_hash,enabled,capacity,last_seen) VALUES (?1,'Fixture','certificate',0,?2,?3)",
                params![pool.to_string(), serde_json::to_string(&capacity)?, now()],
            )?;
            Ok(())
        })?;
        let reader = Store::open_read_only(&path)?;
        assert!(!reader.pools()?[0].enabled);
        assert!(reader.enable_pool(pool, true).is_err());
        writer.enable_pool(pool, true)?;
        assert!(reader.pools()?[0].enabled);
        Ok(())
    }

    #[test]
    fn authorization_delivery_requires_the_current_enabled_pool_identity() -> Result<()> {
        use asp_protocol::authorization::PoolAuthorization;

        let dir = tempfile::tempdir()?;
        let store = Store::open(&dir.path().join("asp.db"))?;
        let pool = Uuid::new_v4();
        let capacity = Capacity {
            backend: Backend::Vm,
            architecture: "x86_64".into(),
            cpu_millis: 1,
            memory_bytes: 1,
            storage_bytes: 0,
            profiles: vec![],
            storage_class: None,
            kubernetes: None,
        };
        store.tx(|tx| {
            tx.execute(
                "INSERT INTO pools (id,name,certificate_hash,enabled,capacity,last_seen) VALUES (?1,'Limited pool','certificate',0,?2,?3)",
                params![pool.to_string(), serde_json::to_string(&capacity)?, now()],
            )?;
            Ok(())
        })?;
        let original = PoolAuthorization {
            sequence: 1,
            storage: "e30=".into(),
            workload: None,
            deployment: None,
        };
        let complete = PoolAuthorization {
            sequence: 2,
            storage: original.storage.clone(),
            workload: Some("e30=".into()),
            deployment: Some("e30=".into()),
        };
        assert!(!store.publish_pool_authorization(Uuid::new_v4(), &original)?);
        assert!(store.publish_pool_authorization(pool, &original)?);
        assert!(store.pool_authorization(pool, "certificate")?.is_none());
        store.enable_pool(pool, true)?;
        assert!(
            store
                .pool_authorization(pool, "different certificate")
                .is_err()
        );
        assert!(
            store
                .pool_authorization(Uuid::new_v4(), "certificate")
                .is_err()
        );
        assert!(store.pool_authorization(pool, "certificate")? == Some(original.clone()));
        assert!(store.publish_pool_authorization(pool, &complete)?);
        assert!(store.publish_pool_authorization(pool, &complete)?);
        assert!(!store.publish_pool_authorization(pool, &original)?);
        assert!(!store.publish_pool_authorization(
            pool,
            &PoolAuthorization {
                sequence: 2,
                ..original
            }
        )?);
        assert!(store.pool_authorization(pool, "certificate")? == Some(complete));
        store.enable_pool(pool, false)?;
        assert!(store.pool_authorization(pool, "certificate")?.is_none());
        Ok(())
    }

    #[test]
    fn a_placed_service_waits_for_its_matching_workload_delivery() -> Result<()> {
        use actr_protocol::verifier::{
            compute::execution::Deployment as SignedDeployment, hash_bytes,
        };
        use asp_protocol::authorization::PoolAuthorization;
        use base64::{Engine, engine::general_purpose::STANDARD};

        let (_dir, store, pool, [service, dependent]) = application_fixture()?;
        let capacity = dependent_application(&store, pool, service, dependent)?;
        let start = pending_job(&store, service)?;
        let mut deployment = deployment_fixture(&store.service(service)?);
        let profile = "signed Realm Profile fixture";
        deployment.package_ref = Some("fixture".into());
        deployment.realm_profile = Some(profile.into());
        store.provisioned(start.clone(), deployment.clone(), None)?;

        let mut storage = PoolAuthorization {
            sequence: 1,
            storage: "e30=".into(),
            workload: None,
            deployment: None,
        };
        assert!(store.publish_pool_authorization(pool, &storage)?);
        assert!(
            store
                .poll(pool, "certificate", &capacity, &[], &[], false)?
                .is_none()
        );
        assert_eq!(store.operation(start.id)?.phase, Phase::WaitingForAgent);

        let mut descriptor = SignedDeployment {
            package_ref: "fixture".into(),
            realm: deployment.realm,
            service,
            pool,
            release: [1; 32],
            profile: hash_bytes(profile.as_bytes()),
            profile_sequence: deployment.profile_sequence,
            archive: hex::decode(deployment.package.service.sha256)?
                .try_into()
                .unwrap(),
            manifest: [2; 32],
            model: [3; 32],
            guest: [4; 32],
            reference: [5; 32],
            hardware_profile: [6; 32],
            inventory: [7; 32],
            device: [8; 32],
            launcher: [9; 32],
            verifier: [10; 32],
            generation: 1,
        };
        storage.sequence = 2;
        storage.workload = Some("e30=".into());
        let actual_profile = descriptor.profile;
        descriptor.profile = [0; 32];
        storage.deployment = Some(STANDARD.encode(serde_json::to_vec(&descriptor)?));
        assert!(store.publish_pool_authorization(pool, &storage)?);
        assert!(
            store
                .poll(pool, "certificate", &capacity, &[], &[], false)?
                .is_none()
        );

        storage.sequence = 3;
        descriptor.profile = actual_profile;
        storage.deployment = Some(STANDARD.encode(serde_json::to_vec(&descriptor)?));
        assert!(store.publish_pool_authorization(pool, &storage)?);
        let task = store
            .poll(pool, "certificate", &capacity, &[], &[], false)?
            .context("matching delivery should release the queued start")?;
        assert_eq!(task.service_id, service);
        Ok(())
    }

    #[test]
    fn authenticated_agent_key_follows_the_registered_certificate() -> Result<()> {
        let (dir, store, pool, [first, second]) = application_fixture()?;
        let capacity = dependent_application(&store, pool, first, second)?;
        let poll = Poll {
            capacity,
            reports: vec![],
            observations: vec![],
            busy: true,
            managed_service_invite_v1: false,
            ready_boot: None,
            fresh_asp_deployment_v1: false,
        };
        assert!(store.authenticated_pool_key(pool).is_err());
        assert!(
            store
                .record_poll(pool, "wrong", Some([4; 32]), &poll)
                .is_err()
        );
        store.record_poll(pool, "certificate", Some([2; 32]), &poll)?;
        assert_eq!(store.authenticated_pool_key(pool)?, [2; 32]);
        store.renew_pool_certificate(pool, "certificate", "same key", |id| {
            Ok(crate::store::test_issuance(
                id,
                "replacement PEM",
                "replacement",
            ))
        })?;
        store.record_poll(pool, "replacement", Some([2; 32]), &poll)?;
        let reader = Store::open_read_only(&dir.path().join("asp.db"))?;
        assert_eq!(reader.authenticated_pool_key(pool)?, [2; 32]);
        store.renew_pool_certificate(pool, "replacement", "another key", |id| {
            Ok(crate::store::test_issuance(id, "rotated PEM", "rotated"))
        })?;
        store.record_poll(pool, "rotated", Some([3; 32]), &poll)?;
        assert_eq!(reader.authenticated_pool_key(pool)?, [3; 32]);
        assert!(
            store
                .record_poll(pool, "replacement", Some([2; 32]), &poll)
                .is_err()
        );
        store.enable_pool(pool, false)?;
        assert!(reader.authenticated_pool_key(pool).is_err());
        Ok(())
    }

    #[test]
    fn renewing_and_recovering_an_agent_preserves_its_pool_and_queued_work() -> Result<()> {
        let (_dir, store, pool, [upstream, downstream]) = application_fixture()?;
        let capacity = dependent_application(&store, pool, upstream, downstream)?;
        let start = pending_job(&store, upstream)?;
        store.provisioned(
            start.clone(),
            deployment_fixture(&store.service(upstream)?),
            None,
        )?;

        let renew = |id| {
            assert_eq!(id, pool);
            Ok(crate::store::test_issuance(
                id,
                "renewed PEM",
                "renewed fingerprint",
            ))
        };
        assert!(
            store
                .renew_pool_certificate(pool, "wrong fingerprint", "csr", renew)
                .is_err()
        );
        let renewed = store.renew_pool_certificate(pool, "certificate", "csr", renew)?;
        assert_eq!(renewed.pool_id, pool);
        let replay = store.renew_pool_certificate(pool, "certificate", "csr", |_| {
            panic!("retry should return the already issued certificate")
        })?;
        assert_eq!(replay.certificate, renewed.certificate);
        assert_eq!(replay.agent_ca_pem, renewed.agent_ca_pem);
        store.confirm_agent_identity(pool, "certificate")?;
        store.confirm_agent_identity(pool, "renewed fingerprint")?;
        assert!(
            store
                .confirm_agent_identity(Uuid::new_v4(), "renewed fingerprint")
                .is_err()
        );
        assert!(store.confirm_agent_identity(pool, "unrelated").is_err());
        store.poll(pool, "certificate", &capacity, &[], &[], true)?;
        store.poll(pool, "renewed fingerprint", &capacity, &[], &[], true)?;
        assert!(store.confirm_agent_identity(pool, "certificate").is_err());
        assert!(
            store
                .poll_next_task(pool, "certificate", false, |_| unreachable!())
                .is_err()
        );

        store.renew_pool_certificate(pool, "renewed fingerprint", "next csr", |id| {
            Ok(crate::store::test_issuance(
                id,
                "pending PEM",
                "pending fingerprint",
            ))
        })?;
        let recover = |id| {
            assert_eq!(id, pool);
            Ok(crate::store::test_issuance(
                id,
                "recovered PEM",
                "recovered fingerprint",
            ))
        };
        store.invite("New pool", "regular token")?;
        assert!(
            store
                .enroll("regular token", "csr", &capacity, Some(pool), recover)
                .is_err()
        );
        store.invite_pool_recovery(pool, "recovery token")?;
        assert!(
            store
                .enroll(
                    "recovery token",
                    "csr",
                    &capacity,
                    Some(Uuid::new_v4()),
                    recover
                )
                .is_err()
        );
        let recovered = store.enroll("recovery token", "csr", &capacity, Some(pool), recover)?;
        assert_eq!(recovered.pool_id, pool);
        let retry = store.enroll("recovery token", "csr", &capacity, Some(pool), |_| {
            panic!("retry must keep the original issuer")
        })?;
        assert_eq!(retry.agent_ca_pem, recovered.agent_ca_pem);
        assert_eq!(retry.certificate, recovered.certificate);
        assert!(
            store
                .poll(pool, "pending fingerprint", &capacity, &[], &[], true)
                .is_err()
        );
        assert!(
            store
                .poll_next_task(pool, "renewed fingerprint", false, |_| unreachable!())
                .is_err()
        );
        let task = store
            .poll(pool, "recovered fingerprint", &capacity, &[], &[], false)?
            .unwrap();
        assert_eq!(task.operation_id, start.id);
        assert_eq!(task.pool_id, pool);
        assert_eq!(store.service(upstream)?.pool_id, Some(pool));
        let pools = store.pools()?;
        assert_eq!(pools.len(), 1);
        assert!(pools[0].enabled);
        Ok(())
    }

    #[test]
    fn removing_a_publisher_preserves_services_and_allows_readding() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let store = Store::open(&directory.path().join("asp.db"))?;
        let publisher_id = Uuid::new_v4();
        let publisher = Publisher {
            summary: PublisherSummary {
                id: publisher_id,
                name: "Test Publisher".into(),
                url: "https://publisher.example/".parse()?,
                key_id: "test-key".into(),
            },
        };
        store.add_publisher(&publisher)?;
        let package = Package {
            name: "Echo".into(),
            profile: "actr.component/1".into(),
            service: Artifact {
                sha256: "a".repeat(64),
                actor_type: "publisher.example/echo@1.0.0".into(),
                public_key: "test-public-key".into(),
                key_id: publisher.summary.key_id.clone(),
            },
            front: None,
            publisher_id: Some(publisher_id),
        };
        let pool = Uuid::new_v4();
        let resources = Resources::for_profile(&package.profile);
        let capacity = Capacity {
            backend: Backend::Vm,
            architecture: "x86_64".into(),
            cpu_millis: resources.cpu_millis,
            memory_bytes: resources.memory_bytes,
            storage_bytes: resources.storage_bytes,
            profiles: vec![package.profile.clone()],
            storage_class: None,
            kubernetes: None,
        };
        store.tx(|tx| {
            tx.execute(
                "INSERT INTO pools (id,name,certificate_hash,enabled,capacity,last_seen) VALUES (?1,'Test pool','certificate',1,?2,?3)",
                params![pool.to_string(), serde_json::to_string(&capacity)?, now()],
            )?;
            Ok(())
        })?;
        let service = store.prepare(
            package,
            "Echo".into(),
            pool,
            resources,
            "request",
            "fingerprint",
        )?;
        let before = serde_json::to_value(&service)?;

        assert!(store.remove_publisher(publisher_id)?);
        assert!(!store.remove_publisher(publisher_id)?);
        assert!(store.publishers()?.is_empty());
        assert_eq!(serde_json::to_value(store.service(service.id)?)?, before);

        let replacement = Publisher {
            summary: PublisherSummary {
                id: Uuid::new_v4(),
                ..publisher.summary
            },
        };
        store.add_publisher(&replacement)?;
        assert_eq!(store.publishers()?.len(), 1);
        assert_eq!(serde_json::to_value(store.service(service.id)?)?, before);
        Ok(())
    }

    #[test]
    fn mixed_profiles_share_the_pool_budget() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let store = Store::open(&directory.path().join("asp.db"))?;
        let pool_id = Uuid::new_v4();
        let capacity = Capacity {
            backend: Backend::Kubernetes,
            architecture: "x86_64".into(),
            cpu_millis: 4000,
            memory_bytes: 4 * 1024 * 1024 * 1024,
            storage_bytes: 10 * 1024 * 1024 * 1024,
            profiles: vec!["actr.native/1".into(), "actr.container/1".into()],
            storage_class: Some("test".into()),
            kubernetes: None,
        };
        let package = |profile: &str| Package {
            name: profile.into(),
            profile: profile.into(),
            service: Artifact {
                sha256: "a".repeat(64),
                actor_type: "publisher.example/service@1.0.0".into(),
                public_key: String::new(),
                key_id: String::new(),
            },
            front: None,
            publisher_id: None,
        };
        store.tx(|tx| {
            tx.execute(
                "INSERT INTO pools (id,name,certificate_hash,enabled,capacity,last_seen) VALUES (?1,'Test pool','test-certificate',1,?2,?3)",
                params![
                    pool_id.to_string(),
                    serde_json::to_string(&capacity)?,
                    now()
                ],
            )?;
            let container = insert_service(tx, package("actr.container/1"), "OCI".into())?;
            check_pool(tx, pool_id, &container)?;
            let mut native = insert_service(tx, package("actr.native/1"), "Native".into())?;
            native.pool_id = Some(pool_id);
            native.state = "reserved".into();
            save_service(tx, &native)?;
            assert!(check_pool(tx, pool_id, &container).is_err());

            native.lease_until = Some(0);
            save_service(tx, &native)?;
            assert!(check_pool(tx, pool_id, &container).is_err());
            native.state = "deleted".into();
            native.pool_id = None;
            save_service(tx, &native)?;
            check_pool(tx, pool_id, &container)
        })
    }

    fn application_fixture() -> Result<(tempfile::TempDir, Store, Uuid, [Uuid; 2])> {
        let dir = tempfile::tempdir()?;
        let store = Store::open(&dir.path().join("asp.db"))?;
        let pool = Uuid::new_v4();
        let resources = Resources::for_profile("actr.component/1");
        let capacity = Capacity {
            backend: Backend::Vm,
            architecture: "x86_64".into(),
            cpu_millis: resources.cpu_millis * 2,
            memory_bytes: resources.memory_bytes * 2,
            storage_bytes: resources.storage_bytes * 2,
            profiles: vec!["actr.component/1".into()],
            storage_class: None,
            kubernetes: None,
        };
        let services = store.tx(|tx| {
            tx.execute(
                "INSERT INTO pools (id,name,certificate_hash,enabled,capacity,last_seen) VALUES (?1,'Test pool','certificate',1,?2,?3)",
                params![pool.to_string(), serde_json::to_string(&capacity)?, now()],
            )?;
            let mut ids = [Uuid::nil(); 2];
            for (id, name) in ids.iter_mut().zip(["Primary", "Dependency"]) {
                let package = Package {
                    name: name.into(),
                    profile: "actr.component/1".into(),
                    service: Artifact {
                        sha256: "a".repeat(64),
                        actor_type: format!("publisher.example/{name}@1.0.0"),
                        public_key: String::new(),
                        key_id: String::new(),
                    },
                    front: None,
                    publisher_id: None,
                };
                let mut service = insert_service(tx, package, name.into())?;
                service.pool_id = Some(pool);
                save_service(tx, &service)?;
                *id = service.id;
            }
            Ok(ids)
        })?;
        Ok((dir, store, pool, services))
    }

    fn inline_specs(
        store: &Store,
        pool: Uuid,
        ids: [Uuid; 2],
    ) -> Result<BTreeMap<String, NewService>> {
        ["main", "worker"]
            .into_iter()
            .zip(ids)
            .map(|(alias, id)| {
                let item = store.service(id)?;
                Ok((
                    alias.to_owned(),
                    NewService {
                        resources: item.prepared_resources(),
                        package: item.package,
                        pool,
                        configuration: PreparedConfig::default(),
                    },
                ))
            })
            .collect()
    }

    #[test]
    fn inline_services_reserve_together_replay_and_cancel_without_becoming_available() -> Result<()>
    {
        let (_dir, store, pool, [a, b]) = application_fixture()?;
        let source = Uuid::new_v4();
        let batch = || -> Result<_> {
            let mut specs = inline_specs(&store, pool, [a, b])?;
            specs.get_mut("main").unwrap().package.publisher_id = Some(source);
            Ok(specs)
        };
        let operation = Uuid::new_v4();
        store.delete_prepared(a)?;
        assert!(
            store
                .reserve_inline(operation, "batch", "main", batch()?)
                .is_err()
        );
        assert_eq!(store.services()?.len(), 2);
        assert!(store.inline_bindings(operation, "batch")?.is_none());
        store.delete_prepared(b)?;
        let service = store.reserve_inline(operation, "batch", "main", batch()?)?;
        let replay = store.reserve_inline(operation, "batch", "main", batch()?)?;
        assert_eq!(service.service_id, replay.service_id);
        assert_eq!(service.dependency_services, replay.dependency_services);
        assert_eq!(
            store.service(replay.service_id)?.package.publisher_id,
            Some(source)
        );
        assert_eq!(
            store
                .service(replay.dependency_services["worker"])?
                .package
                .publisher_id,
            None
        );
        assert!(store.inline_bindings(operation, "other").is_err());
        for id in [service.service_id, service.dependency_services["worker"]] {
            assert_eq!(store.service(id)?.state, "application_reserved");
            assert!(
                store
                    .place_prepared(id, pool, store.service(id)?.resources())
                    .is_err()
            );
        }
        store.cancel_application(operation)?;
        assert!(store.inline_bindings(operation, "batch").is_err());
        for id in [service.service_id, service.dependency_services["worker"]] {
            let canceled = store.service(id)?;
            assert_eq!(canceled.state, "deleted");
            assert!(canceled.pool_id.is_none());
        }
        let another = store.reserve_inline(Uuid::new_v4(), "another", "main", batch()?)?;
        let mut expired = store.service(another.service_id)?;
        expire_at(&mut expired, u64::MAX);
        assert_eq!(expired.state, "deleted");
        assert!(expired.pool_id.is_none());
        Ok(())
    }

    #[test]
    fn inline_rollback_frees_capacity_without_canceling_the_request() -> Result<()> {
        let (_dir, store, pool, ids) = application_fixture()?;
        for id in ids {
            store.delete_prepared(id)?;
        }
        let op = Uuid::new_v4();
        let reserve = |operation| {
            store.reserve_inline(operation, "batch", "main", inline_specs(&store, pool, ids)?)
        };
        let original = reserve(op)?;
        store.release_inline(op, "different")?;
        assert!(reserve(Uuid::new_v4()).is_err());

        // The Admin transaction failed. Other applications can use the full pool.
        store.release_inline(op, "batch")?;
        let other = Uuid::new_v4();
        reserve(other)?;
        assert!(reserve(op).is_err());
        store.cancel_application(other)?;
        let retry = reserve(op)?;
        assert_eq!(retry.service_id, original.service_id);
        assert_eq!(retry.dependency_services, original.dependency_services);
        for id in [retry.service_id, retry.dependency_services["worker"]] {
            let restored = store.service(id)?;
            assert_eq!(restored.lease_id, Some(op));
            assert_eq!(restored.pool_id, Some(pool));
        }
        store.cancel_application(op)?;
        assert!(reserve(op).is_err());
        Ok(())
    }

    #[test]
    fn expired_inline_batch_rebinds_after_restart_with_frozen_ids_and_config() -> Result<()> {
        let (dir, store, pool, ids) = configured_application_fixture()?;
        let mut specs = inline_specs(&store, pool, ids)?;
        specs.get_mut("main").unwrap().configuration = crate::workload_config::test_config();
        for id in ids {
            store.delete_prepared(id)?;
        }
        let op = Uuid::new_v4();
        let bindings = store.reserve_inline(op, "batch", "main", specs)?;
        let service_ids = [bindings.service_id, bindings.dependency_services["worker"]];
        let placements = [
            placement(&store, service_ids[0])?,
            placement(&store, service_ids[1])?,
        ];
        // Crash after the Admin plan commits, before ASP has made the binding durable.
        store.tx(|tx| {
            let count = tx.execute(
                "UPDATE services SET document=json_set(document,'$.lease_until',1)
                 WHERE json_extract(document,'$.inline_operation')=?1",
                [op.to_string()],
            )?;
            assert_eq!(count, 2);
            Ok(())
        })?;
        let grants = store.2.clone();
        drop(store);
        let store = Store::open(&dir.path().join("asp.db"))?
            .with_workload_config(Some(&dir.path().join("workload-key")), grants)?;
        let competing = store.prepare(
            store.service(ids[1])?.package,
            "competing".into(),
            pool,
            store.service(ids[1])?.resources(),
            "other",
            "other",
        )?;
        let bind = || store.reserve_application(op, &placements, ApplicationHold::Binding);
        let error = bind().unwrap_err();
        assert!(is_transient_error(&error));
        for id in service_ids {
            assert!(store.service(id)?.pool_id.is_none(), "partial recovery");
        }
        store.delete_prepared(competing.id)?;
        bind()?;
        bind()?;
        // A late rollback must never undo the now durable binding.
        store.release_inline(op, "batch")?;
        let pools = store.application_placements(op, &service_ids)?;
        for id in service_ids {
            assert_eq!(pools[&id], pool);
            assert!(store.service(id)?.lease_until.is_none());
        }
        let config = store.open_workload_config(pool, &store.service(bindings.service_id)?)?;
        assert_eq!(
            config.values.0,
            crate::workload_config::test_config().values.0
        );
        Ok(())
    }

    fn configured_application_fixture() -> Result<(tempfile::TempDir, Store, Uuid, [Uuid; 2])> {
        let (dir, store, pool, [primary, other]) = application_fixture()?;
        let service = store.service(primary)?;
        let resources = service.prepared_resources();
        store.delete_prepared(primary)?;
        let key = dir.path().join("workload-key");
        std::fs::write(&key, "ab".repeat(32))?;
        let config = crate::workload_config::test_config();
        let grants = BTreeMap::from([(
            service.package.service.sha256.clone(),
            config.terminals.clone(),
        )]);
        let store = store.with_workload_config(Some(&key), BTreeMap::from([(pool, grants)]))?;
        let prepared = store.prepare_configured(
            service.package,
            service.name,
            pool,
            resources,
            ("configured", "fingerprint"),
            config,
        )?;
        Ok((dir, store, pool, [prepared.id, other]))
    }

    fn placement(store: &Store, id: Uuid) -> Result<ApplicationService> {
        Ok(ApplicationService {
            id,
            artifact: store.service(id)?.package.service,
            dependencies: BTreeMap::new(),
        })
    }

    #[test]
    fn reservation_and_binding_recheck_every_service_after_restart() -> Result<()> {
        for (change, reason) in [
            ("revoked", "resource pool HTTP grant"),
            ("changed", "resource pool HTTP grant"),
            ("missing-key", "encryption is not configured"),
            ("rotated-key", "could not decrypt workload configuration"),
        ] {
            let (dir, store, pool, [configured, other]) = configured_application_fixture()?;
            let placements = [placement(&store, other)?, placement(&store, configured)?];
            let operation = Uuid::new_v4();
            store.reserve_application(operation, &placements, ApplicationHold::Reservation)?;
            let mut grants = store.2.clone();
            drop(store);

            let path = dir.path().join("workload-key");
            let mut key = Some(path.as_path());
            match change {
                "revoked" => grants.clear(),
                "changed" => {
                    let digest = &placements[1].artifact.sha256;
                    let terminals = grants.get_mut(&pool).unwrap().get_mut(digest).unwrap();
                    terminals.get_mut("search").unwrap().bearer = false;
                }
                "missing-key" => key = None,
                "rotated-key" => std::fs::write(&path, "cd".repeat(32))?,
                _ => unreachable!(),
            }
            let store =
                Store::open(&dir.path().join("asp.db"))?.with_workload_config(key, grants)?;
            let error = store
                .reserve_application(operation, &placements, ApplicationHold::Binding)
                .unwrap_err();
            assert!(error.to_string().contains(reason), "{change}: {error}");
            for id in [other, configured] {
                let service = store.service(id)?;
                assert_eq!(service.lease_id, Some(operation));
                assert!(service.lease_until.is_some());
            }

            store.cancel_application(operation)?;
            let error = store
                .reserve_application(Uuid::new_v4(), &placements, ApplicationHold::Reservation)
                .unwrap_err();
            assert!(error.to_string().contains(reason), "{change}: {error}");
            for id in [other, configured] {
                let service = store.service(id)?;
                assert_eq!(service.state, "available");
                assert!(service.lease_id.is_none() && service.realm.is_none());
            }
            assert!(store.operations()?.is_empty());
        }
        Ok(())
    }

    #[test]
    fn binding_replay_rechecks_grants_but_published_dispatch_can_reconcile() -> Result<()> {
        let (_dir, mut store, pool, [id, _]) = configured_application_fixture()?;
        let operation_id = Uuid::new_v4();
        let placements = vec![placement(&store, id)?];
        store.reserve_application(operation_id, &placements, ApplicationHold::Binding)?;
        store.2.clear();
        assert!(
            store
                .reserve_application(operation_id, &placements, ApplicationHold::Binding)
                .is_err()
        );
        let input = crate::protocol::DispatchApplication {
            operation_id,
            service_id: id,
            dependency_services: BTreeMap::new(),
            placements: BTreeMap::from([(id, pool)]),
            realm_profile: "signed profile".into(),
            agent_redeems_invite: false,
        };
        let operation =
            store.launch_application(&input, placements, "dispatch", "test@example.com", true)?;
        let error = store
            .check_workload_config(&store.service(id)?)
            .unwrap_err();
        assert!(error.to_string().contains("resource pool HTTP grant"));
        store.provisioning_failed(operation, error.to_string())?;
        assert_eq!(store.service(id)?.state, "failed");
        Ok(())
    }

    #[test]
    fn application_reservation_is_atomic_under_contention() -> Result<()> {
        let (_dir, store, _pool, [primary, dependency]) = application_fixture()?;
        let competing = Uuid::new_v4();
        store.reserve_application(
            competing,
            &[placement(&store, dependency)?],
            ApplicationHold::Binding,
        )?;
        let request = Uuid::new_v4();
        let failure = store.reserve_application(
            request,
            &[placement(&store, primary)?, placement(&store, dependency)?],
            ApplicationHold::Reservation,
        );
        assert!(matches!(failure, Err(error) if error.is::<PlacementUnavailable>()));
        let service = store.service(primary)?;
        assert_eq!(service.state, "available");
        assert!(service.realm.is_none() && service.lease_id.is_none());
        store.cancel_application(competing)?;

        let start = std::sync::Barrier::new(2);
        let first = placement(&store, primary)?;
        let second = placement(&store, primary)?;
        let attempt = |service| {
            start.wait();
            store.reserve_application(Uuid::new_v4(), &[service], ApplicationHold::Reservation)
        };
        std::thread::scope(|scope| {
            let first = scope.spawn(move || attempt(first));
            let second = scope.spawn(move || attempt(second));
            assert_ne!(
                first.join().unwrap().is_ok(),
                second.join().unwrap().is_ok()
            );
        });
        assert!(store.operations()?.is_empty());
        Ok(())
    }

    #[test]
    fn expired_application_reservation_recovers_and_dispatches_only_once() -> Result<()> {
        use crate::protocol::DispatchApplication;

        let (_dir, store, pool, [primary, _dependency]) = application_fixture()?;
        let operation_id = Uuid::new_v4();
        let request = DispatchApplication {
            operation_id,
            service_id: primary,
            dependency_services: BTreeMap::new(),
            placements: BTreeMap::from([(primary, pool)]),
            realm_profile: "signed profile".into(),
            agent_redeems_invite: false,
        };
        let expire_reservation = |id| {
            store.tx(|tx| {
                let mut service = load_service(tx, id)?;
                service.lease_until = Some(0);
                save_service(tx, &service)
            })
        };
        store.reserve_application(
            operation_id,
            &[placement(&store, primary)?],
            ApplicationHold::Reservation,
        )?;
        assert_eq!(store.service(primary)?.lease_id, Some(operation_id));
        expire_reservation(primary)?;

        store.reserve_application(
            Uuid::new_v4(),
            &[placement(&store, primary)?],
            ApplicationHold::Reservation,
        )?;
        let deploy = || {
            store.launch_application(
                &request,
                vec![placement(&store, primary)?],
                "dispatch",
                "test@publisher.example",
                true,
            )
        };
        assert!(matches!(deploy(), Err(error) if error.is::<PlacementUnavailable>()));
        assert!(store.operations()?.is_empty());
        expire_reservation(primary)?;

        assert_eq!(deploy()?.id, operation_id);
        assert!(store.cancel_application(operation_id).is_err());
        store.enable_pool(pool, false)?;
        assert_eq!(deploy()?.id, operation_id);
        assert_eq!(store.operations()?.len(), 1);
        assert_eq!(
            store.service(primary)?.realm.as_deref(),
            Some("test@publisher.example")
        );
        Ok(())
    }

    #[test]
    fn invitation_tasks_require_a_capable_agent_and_keep_private_keys_off_asp() -> Result<()> {
        use crate::protocol::DispatchApplication;

        let (_directory, store, pool, [service_id, _]) = application_fixture()?;
        let operation_id = Uuid::new_v4();
        let request = DispatchApplication {
            operation_id,
            service_id,
            dependency_services: BTreeMap::new(),
            placements: BTreeMap::from([(service_id, pool)]),
            realm_profile: "signed profile".into(),
            agent_redeems_invite: true,
        };
        store.reserve_application(
            operation_id,
            &[placement(&store, service_id)?],
            ApplicationHold::Reservation,
        )?;
        let operation = store.launch_application(
            &request,
            vec![placement(&store, service_id)?],
            "dispatch",
            "test@publisher.example",
            false,
        )?;
        assert!(store.service_key(service_id).is_err());
        store.provisioned(
            operation,
            deployment_fixture(&store.service(service_id)?),
            None,
        )?;
        assert!(
            store
                .poll_next_task(pool, "certificate", false, |_| unreachable!())?
                .is_none()
        );
        let task = store
            .poll_next_task(pool, "certificate", true, |_| {
                Ok(ServiceAdmission::Joined {
                    package_ref: "primary".into(),
                    key_id: "fixture-key".into(),
                })
            })?
            .context("missing task")?
            .task;
        assert!(task.agent_redeems_invite);
        assert!(task.realm_client.is_none());
        assert!(
            store
                .with_invite_task(
                    pool,
                    "wrong certificate",
                    service_id,
                    operation_id,
                    "asp.example",
                    |_, _| Ok(())
                )
                .is_err()
        );
        store.with_invite_task(
            pool,
            "certificate",
            service_id,
            operation_id,
            "asp.example",
            |claimed, local_manifest| {
                assert!(local_manifest.is_none());
                assert_eq!(claimed.revision, task.revision);
                Ok(())
            },
        )?;
        let original = store.tx(|tx| {
            let raw: String = tx.query_row(
                "SELECT task FROM operations WHERE id=?1",
                [operation_id.to_string()],
                |row| row.get(0),
            )?;
            let mut stale: Task = serde_json::from_str(&raw)?;
            stale.revision = stale.revision.saturating_add(1);
            tx.execute(
                "UPDATE operations SET task=?1 WHERE id=?2",
                params![serde_json::to_string(&stale)?, operation_id.to_string()],
            )?;
            Ok(raw)
        })?;
        assert!(
            store
                .with_invite_task(
                    pool,
                    "certificate",
                    service_id,
                    operation_id,
                    "asp.example",
                    |_, _| -> Result<()> { unreachable!("stale task dispatched an invitation") },
                )
                .is_err()
        );
        store.tx(|tx| {
            tx.execute(
                "UPDATE operations SET task=?1 WHERE id=?2",
                params![original, operation_id.to_string()],
            )?;
            Ok(())
        })?;
        store.cancel_service_deployment(service_id, Uuid::new_v4())?;
        assert!(
            store
                .with_invite_task(
                    pool,
                    "certificate",
                    service_id,
                    operation_id,
                    "asp.example",
                    |_, _| Ok(())
                )
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn an_expired_invite_leaves_the_pool_free_to_stop_another_service() -> Result<()> {
        use crate::protocol::DispatchApplication;

        let (directory, store, pool, [waiting_service, other_service]) = application_fixture()?;
        let capacity = store.pools()?.remove(0).capacity;
        let provision = |service_id, realm: &str, uses_invite| -> Result<Operation> {
            let request = DispatchApplication {
                operation_id: Uuid::new_v4(),
                service_id,
                dependency_services: BTreeMap::new(),
                placements: BTreeMap::from([(service_id, pool)]),
                realm_profile: "signed profile".into(),
                agent_redeems_invite: uses_invite,
            };
            let operation = store.launch_application(
                &request,
                vec![placement(&store, service_id)?],
                realm,
                realm,
                !uses_invite,
            )?;
            let mut deployment = deployment_fixture(&store.service(service_id)?);
            deployment.realm = realm.into();
            deployment.open_join = !uses_invite;
            store.provisioned(operation.clone(), deployment, None)?;
            Ok(operation)
        };
        provision(other_service, "other@example.com", false)?;
        let start_other = store
            .poll(pool, "certificate", &capacity, &[], &[], false)?
            .context("other Service start")?;
        store.poll(
            pool,
            "certificate",
            &capacity,
            &[successful_report(
                &start_other,
                Some("1.other@example.com".into()),
            )],
            &[],
            true,
        )?;

        let start = provision(waiting_service, "waiting@example.com", true)?;
        let offer = |id: &str| ServiceAdmission::JoinRequired {
            package_ref: "primary".into(),
            invite_id: id.into(),
            service_invite: format!("{id}-fixture"),
            expires_at: "2099-01-01T00:00:00Z".into(),
        };
        let initial = store
            .poll_next_task(pool, "certificate", true, |_| Ok(offer("original")))?
            .context("initial invitation")?;
        assert_eq!(initial.task.operation_id, start.id);
        let stop = store.action(other_service, Action::Stop, "stop-other")?;

        let awaiting = |task: &Task| {
            assert_eq!(task.operation_id, start.id);
            Ok(ServiceAdmission::AwaitingInvite)
        };
        let delivered = store
            .poll_next_task(pool, "certificate", true, awaiting)?
            .context("the unrelated stop must be dispatched in the same poll")?;
        assert_eq!(delivered.task.operation_id, stop.id);
        assert!(delivered.service_admission.is_none());
        assert_eq!(store.operation(start.id)?.phase, Phase::WaitingForInvite);

        let mut late = successful_report(&initial.task, None);
        late.phase = Phase::Running;
        store.poll(
            pool,
            "certificate",
            &capacity,
            &[late, successful_report(&delivered.task, None)],
            &[],
            true,
        )?;
        assert_eq!(store.operation(stop.id)?.phase, Phase::Succeeded);
        assert_eq!(store.service(other_service)?.state, "stopped");
        drop(store);

        let store = Store::open(&directory.path().join("asp.db"))?;
        assert_eq!(store.operation(start.id)?.phase, Phase::WaitingForInvite);
        assert!(
            store
                .poll_next_task(pool, "certificate", true, awaiting)?
                .is_none()
        );
        let resumed = store
            .poll_next_task(pool, "certificate", true, |_| Ok(offer("renewed")))?
            .context("Owner's replacement invitation")?;
        assert_eq!(resumed.task.operation_id, start.id);
        assert_eq!(resumed.task.revision, start.revision);
        assert!(matches!(
            resumed.service_admission,
            Some(ServiceAdmission::JoinRequired { invite_id, .. }) if invite_id == "renewed"
        ));
        assert_eq!(store.operation(start.id)?.phase, Phase::Running);

        assert!(
            store
                .poll_next_task(pool, "certificate", true, awaiting)?
                .is_none()
        );
        let cancellation = store.cancel_service_deployment(waiting_service, Uuid::new_v4())?;
        let cleanup = store
            .poll_next_task(pool, "certificate", true, |_| {
                panic!("canceled start was offered")
            })?
            .context("cancellation must remain dispatchable")?;
        assert_eq!(cleanup.task.operation_id, cancellation.id);
        assert_eq!(cleanup.task.action, Action::Delete);
        Ok(())
    }

    #[test]
    fn bound_application_outlives_reservation_and_blocks_other_applications() -> Result<()> {
        let (dir, store, pool, [primary, _]) = application_fixture()?;
        let operation = Uuid::new_v4();
        let selected = || Ok::<_, anyhow::Error>([placement(&store, primary)?]);
        store.reserve_application(operation, &selected()?, ApplicationHold::Reservation)?;
        store.reserve_application(operation, &selected()?, ApplicationHold::Binding)?;
        store.reserve_application(operation, &selected()?, ApplicationHold::Reservation)?;
        drop(store);
        let store = Store::open(&dir.path().join("asp.db"))?;
        store.tx(|tx| {
            let service = load_service_at(tx, primary, now() + 2 * LEASE_SECONDS)?;
            assert_eq!(service.state, "application_reserved");
            assert_eq!(service.lease_id, Some(operation));
            assert!(service.lease_until.is_none());
            Ok(())
        })?;
        let contender = Uuid::new_v4();
        let failure = store.reserve_application(
            contender,
            &[placement(&store, primary)?],
            ApplicationHold::Reservation,
        );
        assert!(matches!(failure, Err(error) if error.is::<PlacementUnavailable>()));
        store.cancel_application(operation)?;
        store.cancel_application(operation)?;
        let stale_dispatch = crate::protocol::DispatchApplication {
            operation_id: operation,
            service_id: primary,
            dependency_services: BTreeMap::new(),
            placements: BTreeMap::from([(primary, pool)]),
            realm_profile: "signed profile".into(),
            agent_redeems_invite: false,
        };
        assert!(
            store
                .launch_application(
                    &stale_dispatch,
                    vec![placement(&store, primary)?],
                    "dispatch",
                    "test@publisher.example",
                    true,
                )
                .is_err()
        );
        store.reserve_application(
            contender,
            &[placement(&store, primary)?],
            ApplicationHold::Reservation,
        )?;
        assert_eq!(store.service(primary)?.lease_id, Some(contender));
        assert!(store.operations()?.is_empty());
        Ok(())
    }

    #[test]
    fn discovery_reads_only_the_live_deployed_dependency() -> Result<()> {
        use actr_protocol::{app_profile::AppPackageSelection, managed_egress::ManagedActrBinding};
        let (dir, store, _, [primary, child]) = application_fixture()?;
        let realm = "test@example.com";
        let primary_id = "1.test@example.com";
        let child_id = "2.test@example.com";
        let replica_id = "3.test@example.com";
        let mut parent = store.service(primary)?;
        let mut worker = store.service(child)?;
        let selected: AppPackageSelection = serde_json::from_value(serde_json::json!({
            "front_package":"front","primary_package":"qwen",
            "packages":{
                "front":{"href":"https://example.com/f","type":"publisher.example/Front@1.0.0","sha256":"f".repeat(64),"dependencies":{"service":"qwen"}},
                "qwen":{"href":"https://example.com/q","type":parent.package.service.actor_type,"sha256":parent.package.service.sha256,"dependencies":{"search":"worker"}},
                "worker":{"href":"https://example.com/w","type":worker.package.service.actor_type,"sha256":worker.package.service.sha256}
            }
        }))?;
        let operation = Uuid::new_v4();
        for (service, id) in [(&mut parent, primary_id), (&mut worker, child_id)] {
            service.inline_operation = Some(operation);
            service.realm = Some(realm.into());
            service.state = "running".into();
            service.actr_id = Some(id.into());
            service.observed = Some(ObservedWorkload {
                sample: WorkloadObservation {
                    service_id: service.id,
                    revision: service.revision,
                    health: WorkloadHealth::Ready,
                    reason: None,
                },
                received_at: now(),
            });
            service.deployment = Some(deployment_fixture(service));
            service.application = Some(Application {
                signed_profile: None,
                generate_peer_acl: true,
                dependencies: BTreeMap::new(),
                agent_redeems_invite: true,
            });
        }
        parent
            .application
            .as_mut()
            .unwrap()
            .dependencies
            .insert("search".into(), child);
        parent.deployment.as_mut().unwrap().dependencies.insert(
            "search".into(),
            ManagedActrBinding {
                target: child_id.into(),
                package_sha256: worker.package.service.sha256.clone(),
                actr_type: worker.package.service.actor_type.clone(),
            },
        );
        let mut replica = worker.clone();
        replica.id = Uuid::new_v4();
        replica.actr_id = Some(replica_id.into());
        replica.observed.as_mut().unwrap().sample.service_id = replica.id;
        store.tx(|tx| {
            save_service(tx, &parent)?;
            save_service(tx, &worker)?;
            tx.execute(
                "INSERT INTO services(id,document) VALUES (?1,?2)",
                params![replica.id.to_string(), serde_json::to_string(&replica)?],
            )?;
            Ok(())
        })?;
        let read = |id, version, selection| {
            discovery::bindings(&dir.path().join("asp.db"), realm, id, version, selection)
        };
        assert_eq!(
            read(primary_id, 1, &selected)?,
            BTreeMap::from([("worker".into(), child_id.into())])
        );
        assert!(read(replica_id, 1, &selected)?.is_empty());
        assert!(read(primary_id, 2, &selected)?.is_empty());
        let mut broken = selected.clone();
        broken
            .packages
            .get_mut("qwen")
            .unwrap()
            .dependencies
            .clear();
        assert!(read(primary_id, 1, &broken)?.is_empty());
        let mut wrong = selected.clone();
        wrong.packages.get_mut("worker").unwrap().sha256 = "b".repeat(64);
        assert!(read(primary_id, 1, &wrong)?.is_empty());
        for change in [
            "replaced",
            "expired",
            "revision",
            "unhealthy",
            "other_app",
            "deleted",
        ] {
            let mut changed = worker.clone();
            match change {
                "replaced" => changed.actr_id = Some("4.test@example.com".into()),
                "expired" => {
                    changed.observed.as_mut().unwrap().received_at =
                        now() - WORKLOAD_HEALTH_TTL_SECONDS
                }
                "revision" => changed.revision += 1,
                "unhealthy" => {
                    changed.observed.as_mut().unwrap().sample.health = WorkloadHealth::NotReady
                }
                "other_app" => changed.inline_operation = Some(Uuid::new_v4()),
                _ => changed.mark_deleted(),
            }
            store.tx(|tx| save_service(tx, &changed))?;
            assert!(read(primary_id, 1, &selected)?.is_empty(), "{change}");
        }
        Ok(())
    }

    fn deployment_fixture(service: &Service) -> Deployment {
        Deployment {
            package: service.package.clone(),
            realm: "test@example.com".into(),
            issuer: String::new(),
            signaling: String::new(),
            ice_urls: Vec::new(),
            pool_package_file: None,
            service_href: String::new(),
            package_ref: None,
            dependencies: BTreeMap::new(),
            public_https: BTreeMap::new(),
            streaming_https: BTreeMap::new(),
            http_terminals: Default::default(),
            workload_config: Default::default(),
            generate_peer_acl: false,
            open_join: true,
            profile_sequence: 1,
            realm_profile: None,
            cpu_millis: 2000,
            memory_bytes: 4 * 1024 * 1024 * 1024,
            storage_bytes: 1024 * 1024 * 1024,
        }
    }

    fn dependent_application(
        store: &Store,
        pool: Uuid,
        upstream: Uuid,
        downstream: Uuid,
    ) -> Result<Capacity> {
        let mut capacity = store.pools()?.remove(0).capacity;
        capacity.cpu_millis *= 2;
        capacity.memory_bytes *= 2;
        capacity.storage_bytes *= 2;
        store.tx(|tx| {
            tx.execute(
                "UPDATE pools SET capacity=?2 WHERE id=?1",
                params![pool.to_string(), serde_json::to_string(&capacity)?],
            )?;
            Ok(())
        })?;
        let mut consumer = placement(store, downstream)?;
        consumer.dependencies.insert("index".into(), upstream);
        store.launch_application(
            &crate::protocol::DispatchApplication {
                operation_id: Uuid::new_v4(),
                service_id: downstream,
                dependency_services: BTreeMap::from([("index".into(), upstream)]),
                placements: BTreeMap::from([(upstream, pool), (downstream, pool)]),
                realm_profile: "signed profile".into(),
                agent_redeems_invite: false,
            },
            vec![placement(store, upstream)?, consumer],
            "dispatch",
            "test@example.com",
            true,
        )?;
        Ok(capacity)
    }

    fn pending_job(store: &Store, service: Uuid) -> Result<Operation> {
        store
            .provisioning()?
            .into_iter()
            .find_map(|(record, operation)| (record.id == service).then_some(operation))
            .context("missing provisioning job")
    }

    fn successful_report(task: &Task, actr_id: Option<String>) -> Report {
        Report {
            operation_id: task.operation_id,
            service_id: task.service_id,
            revision: task.revision,
            phase: Phase::Succeeded,
            actr_id,
            detail: "completed".into(),
        }
    }

    #[test]
    fn moving_prepared_service_requires_matching_http_grants() -> Result<()> {
        let (_dir, mut store, original_pool, [service_id, _]) = configured_application_fixture()?;
        let terminals = crate::workload_config::test_config().terminals;
        let capacity = store.pools()?.remove(0).capacity;
        let target_pool = Uuid::new_v4();
        store.tx(|tx| {
            tx.execute(
                "INSERT INTO pools (id,name,certificate_hash,enabled,capacity,last_seen) VALUES (?1,'Other pool','other-certificate',1,?2,?3)",
                params![
                    target_pool.to_string(),
                    serde_json::to_string(&capacity)?,
                    now()
                ],
            )?;
            Ok(())
        })?;

        let original = store.service(service_id)?;
        let resources = original.prepared_resources();
        assert!(
            store
                .place_prepared(service_id, target_pool, resources)
                .is_err()
        );
        assert_eq!(store.service(service_id)?.pool_id, Some(original_pool));

        let mut different = terminals.clone();
        different.get_mut("search").unwrap().method = "POST".into();
        store.2.insert(
            target_pool,
            BTreeMap::from([(original.package.service.sha256.clone(), different)]),
        );
        assert!(
            store
                .place_prepared(service_id, target_pool, resources)
                .is_err()
        );
        assert_eq!(store.service(service_id)?.pool_id, Some(original_pool));

        store.2.insert(
            target_pool,
            BTreeMap::from([(original.package.service.sha256.clone(), terminals.clone())]),
        );
        let moved = store.place_prepared(service_id, target_pool, resources)?;
        assert_eq!(moved.pool_id, Some(target_pool));
        assert_eq!(
            store.open_workload_config(target_pool, &moved)?.terminals,
            terminals
        );
        Ok(())
    }

    #[test]
    fn prepared_budget_survives_cancellation_and_moves_atomically() -> Result<()> {
        let (dir, store, first_pool, [first, second]) = application_fixture()?;
        let capacity = store.pools()?.remove(0).capacity;
        let second_pool = Uuid::new_v4();
        store.tx(|tx| {
            tx.execute(
                "INSERT INTO pools (id,name,certificate_hash,enabled,capacity,last_seen) VALUES (?1,'Other pool','other-certificate',1,?2,?3)",
                params![
                    second_pool.to_string(),
                    serde_json::to_string(&capacity)?,
                    now()
                ],
            )?;
            Ok(())
        })?;
        let resources = store.service(first)?.prepared_resources();
        store.place_prepared(first, second_pool, resources)?;
        let operation = Uuid::new_v4();
        store.reserve_application(
            operation,
            &[placement(&store, first)?],
            ApplicationHold::Binding,
        )?;
        assert!(store.place_prepared(first, first_pool, resources).is_err());
        assert!(store.delete_prepared(first).is_err());
        store.cancel_application(operation)?;
        assert_eq!(store.service(first)?.pool_id, Some(second_pool));
        drop(store);
        let store = Store::open(&dir.path().join("asp.db"))?;
        assert_eq!(store.service(first)?.pool_id, Some(second_pool));
        assert_eq!(store.service(first)?.state, "available");
        assert_eq!(store.service(second)?.pool_id, Some(first_pool));
        store.delete_prepared(first)?;
        assert!(store.service(first)?.pool_id.is_none());
        let package = store.service(second)?.package;
        let prepared = store.prepare(
            package.clone(),
            "replacement".into(),
            second_pool,
            resources,
            "one",
            "fingerprint",
        )?;
        let replay = store.prepare(
            package,
            "replacement".into(),
            second_pool,
            resources,
            "one",
            "fingerprint",
        )?;
        assert_eq!(prepared.id, replay.id);
        Ok(())
    }

    #[test]
    fn prepare_concurrency_does_not_overallocate_pool_budget() -> Result<()> {
        let (dir, store, pool, [first, second]) = application_fixture()?;
        let package = store.service(first)?.package;
        let resources = store.service(first)?.prepared_resources();
        store.delete_prepared(first)?;
        store.delete_prepared(second)?;
        store.tx(|tx| {
            let mut capacity: Capacity = serde_json::from_str(&tx.query_row::<String, _, _>(
                "SELECT capacity FROM pools WHERE id=?1",
                [pool.to_string()],
                |row| row.get(0),
            )?)?;
            capacity.cpu_millis = resources.cpu_millis;
            capacity.memory_bytes = resources.memory_bytes;
            capacity.storage_bytes = resources.storage_bytes;
            tx.execute(
                "UPDATE pools SET capacity=?2 WHERE id=?1",
                params![pool.to_string(), serde_json::to_string(&capacity)?],
            )?;
            Ok(())
        })?;
        let other_store = Store::open(&dir.path().join("asp.db"))?;
        let barrier = std::sync::Barrier::new(2);
        let run = |store: &Store, key: &'static str| {
            barrier.wait();
            store.prepare(package.clone(), key.into(), pool, resources, key, key)
        };
        std::thread::scope(|scope| {
            let first = scope.spawn(|| run(&store, "first"));
            let second = scope.spawn(|| run(&other_store, "second"));
            assert_ne!(
                first.join().unwrap().is_ok(),
                second.join().unwrap().is_ok()
            );
        });
        assert_eq!(
            store
                .services()?
                .into_iter()
                .filter(|service| service.state == "available")
                .count(),
            1
        );
        Ok(())
    }

    #[test]
    fn application_tasks_follow_each_prepared_services_pool() -> Result<()> {
        let (_dir, store, primary_pool, [primary, dependency]) = application_fixture()?;
        let capacity = store.pools()?.remove(0).capacity;
        let dependency_pool = Uuid::new_v4();
        store.tx(|tx| {
            tx.execute(
                "INSERT INTO pools (id,name,certificate_hash,enabled,capacity,last_seen) VALUES (?1,'Other pool','other-certificate',1,?2,?3)",
                params![
                    dependency_pool.to_string(),
                    serde_json::to_string(&capacity)?,
                    now()
                ],
            )?;
            Ok(())
        })?;
        let resources = store.service(dependency)?.prepared_resources();
        store.place_prepared(dependency, dependency_pool, resources)?;
        let mut caller = placement(&store, primary)?;
        caller.dependencies.insert("index".into(), dependency);
        let selected = vec![placement(&store, dependency)?, caller];
        let operation = Uuid::new_v4();
        store.reserve_application(operation, &selected, ApplicationHold::Binding)?;
        let placements = store.application_placements(operation, &[primary, dependency])?;
        assert_eq!(
            placements,
            BTreeMap::from([(primary, primary_pool), (dependency, dependency_pool)])
        );
        let request = crate::protocol::DispatchApplication {
            operation_id: operation,
            service_id: primary,
            dependency_services: BTreeMap::from([("index".into(), dependency)]),
            placements,
            realm_profile: "signed profile".into(),
            agent_redeems_invite: false,
        };
        store.launch_application(&request, selected, "dispatch", "test@example.com", true)?;
        let index_operation = pending_job(&store, dependency)?;
        store.provisioned(
            index_operation,
            deployment_fixture(&store.service(dependency)?),
            None,
        )?;
        assert!(
            store
                .poll(primary_pool, "certificate", &capacity, &[], &[], false)?
                .is_none()
        );
        let task = store
            .poll(
                dependency_pool,
                "other-certificate",
                &capacity,
                &[],
                &[],
                false,
            )?
            .context("dependency task")?;
        assert_eq!(task.pool_id, dependency_pool);
        let observation = WorkloadObservation {
            service_id: dependency,
            revision: task.revision,
            health: WorkloadHealth::Ready,
            reason: None,
        };
        store.poll(
            dependency_pool,
            "other-certificate",
            &capacity,
            &[successful_report(&task, Some("1.test@example.com".into()))],
            &[observation],
            true,
        )?;
        let caller_operation = pending_job(&store, primary)?;
        assert!(store.dependency_bindings(&caller_operation)?.is_some());
        store.provisioned(
            caller_operation,
            deployment_fixture(&store.service(primary)?),
            None,
        )?;
        let task = store
            .poll(primary_pool, "certificate", &capacity, &[], &[], false)?
            .context("primary task")?;
        assert_eq!(task.pool_id, primary_pool);
        assert_eq!(task.service_id, primary);
        Ok(())
    }

    #[test]
    fn dispatch_rejects_a_changed_pool_without_claiming_services() -> Result<()> {
        let (_dir, store, pool, [primary, _]) = application_fixture()?;
        let operation = Uuid::new_v4();
        let request = crate::protocol::DispatchApplication {
            operation_id: operation,
            service_id: primary,
            dependency_services: BTreeMap::new(),
            placements: BTreeMap::from([(primary, Uuid::new_v4())]),
            realm_profile: "signed profile".into(),
            agent_redeems_invite: false,
        };
        assert!(
            store
                .launch_application(
                    &request,
                    vec![placement(&store, primary)?],
                    "dispatch",
                    "test@example.com",
                    true
                )
                .is_err()
        );
        let service = store.service(primary)?;
        assert_eq!(service.state, "available");
        assert_eq!(service.pool_id, Some(pool));
        assert!(service.lease_id.is_none());
        assert!(store.operations()?.is_empty());
        Ok(())
    }

    #[test]
    fn mismatched_restart_report_does_not_block_unrelated_work() -> Result<()> {
        let (_dir, store, pool, [first, second]) = application_fixture()?;
        let mut capacity = store.pools()?.remove(0).capacity;
        capacity.cpu_millis *= 2;
        capacity.memory_bytes *= 2;
        capacity.storage_bytes *= 2;
        store.tx(|tx| {
            tx.execute(
                "UPDATE pools SET capacity=?2 WHERE id=?1",
                params![pool.to_string(), serde_json::to_string(&capacity)?],
            )?;
            Ok(())
        })?;
        store.launch_application(
            &crate::protocol::DispatchApplication {
                operation_id: Uuid::new_v4(),
                service_id: first,
                dependency_services: BTreeMap::from([("other".into(), second)]),
                placements: BTreeMap::from([(first, pool), (second, pool)]),
                realm_profile: "signed profile".into(),
                agent_redeems_invite: false,
            },
            vec![placement(&store, first)?, placement(&store, second)?],
            "dispatch",
            "test@example.com",
            true,
        )?;
        store.provisioned(
            pending_job(&store, first)?,
            deployment_fixture(&store.service(first)?),
            None,
        )?;
        let start = store
            .poll(pool, "certificate", &capacity, &[], &[], false)?
            .context("first start task")?;
        let original = "1.test@example.com".to_owned();
        store.poll(
            pool,
            "certificate",
            &capacity,
            &[successful_report(&start, Some(original.clone()))],
            &[],
            true,
        )?;
        let restart = store.action(first, Action::Restart, "restart-first")?;
        let restart_task = store
            .poll(pool, "certificate", &capacity, &[], &[], false)?
            .context("restart task")?;
        assert_eq!(restart_task.operation_id, restart.id);

        store.provisioned(
            pending_job(&store, second)?,
            deployment_fixture(&store.service(second)?),
            None,
        )?;
        let bad = successful_report(&restart_task, Some("2.test@example.com".into()));
        let other_pool = Uuid::new_v4();
        store.tx(|tx| {
            tx.execute(
                "INSERT INTO pools (id,name,certificate_hash,enabled,capacity,last_seen) VALUES (?1,'Other pool','other-certificate',1,?2,?3)",
                params![
                    other_pool.to_string(),
                    serde_json::to_string(&capacity)?,
                    now()
                ],
            )?;
            Ok(())
        })?;
        assert!(
            store
                .poll(
                    other_pool,
                    "other-certificate",
                    &capacity,
                    std::slice::from_ref(&bad),
                    &[],
                    false
                )
                .is_err()
        );
        assert_eq!(store.operation(restart.id)?.phase, Phase::Running);
        assert_eq!(
            store.service(first)?.actr_id.as_deref(),
            Some(original.as_str())
        );
        let next = store
            .poll(
                pool,
                "certificate",
                &capacity,
                std::slice::from_ref(&bad),
                &[],
                false,
            )?
            .context("unrelated task remains dispatchable")?;
        assert_eq!(next.service_id, second);
        let failed = store.operation(restart.id)?;
        assert_eq!(failed.phase, Phase::Failed);
        assert!(failed.detail.contains("different ActrId"));
        let first_service = store.service(first)?;
        assert_eq!(first_service.state, "failed");
        assert_eq!(first_service.actr_id.as_deref(), Some(original.as_str()));
        // An Agent retry after the acknowledgement must be harmless.
        store.poll(pool, "certificate", &capacity, &[bad], &[], true)?;
        assert_eq!(store.operation(restart.id)?.phase, Phase::Failed);
        Ok(())
    }

    #[test]
    fn invalid_workload_config_does_not_block_other_tasks() -> Result<()> {
        use crate::protocol::DispatchApplication;

        for (failure, reason) in [
            (
                "revoked",
                "resource pool HTTP grant does not match the prepared Service",
            ),
            ("rotated", "could not decrypt workload configuration"),
            ("contract", "invalid signed terminal"),
        ] {
            let (dir, mut store, pool, [invalid, healthy]) = configured_application_fixture()?;
            let provision = |service_id, realm: &str| -> Result<Operation> {
                let request = DispatchApplication {
                    operation_id: Uuid::new_v4(),
                    service_id,
                    dependency_services: BTreeMap::new(),
                    placements: BTreeMap::from([(service_id, pool)]),
                    realm_profile: "signed profile".into(),
                    agent_redeems_invite: false,
                };
                let operation = store.launch_application(
                    &request,
                    vec![placement(&store, service_id)?],
                    realm,
                    realm,
                    true,
                )?;
                let mut deployment = deployment_fixture(&store.service(service_id)?);
                deployment.realm = realm.into();
                store.provisioned(operation.clone(), deployment, None)?;
                Ok(operation)
            };
            let rejected = provision(invalid, "invalid@example.com")?;
            let next = provision(healthy, "healthy@example.com")?;

            // Change the grant or key after provisioning but before the Agent polls.
            if failure == "revoked" {
                store.2.clear();
            } else if failure == "rotated" {
                let replacement = dir.path().join("replacement-workload-key");
                std::fs::write(&replacement, "cd".repeat(32))?;
                store.1 = Some(crate::workload_config::ConfigKey::read(&replacement)?);
            }
            let delivered = store
                .poll_with_grants(
                    pool,
                    "certificate",
                    false,
                    false,
                    None,
                    |_| unreachable!(),
                    |deployment| {
                        ensure!(
                            deployment.realm != "invalid@example.com",
                            "invalid signed terminal"
                        );
                        Ok(())
                    },
                )?
                .context("unrelated Service must still be dispatched in the same poll")?;
            assert_eq!(delivered.task.operation_id, next.id);
            assert!(delivered.task.deployment.workload_config.is_empty());
            let operation = store.operation(rejected.id)?;
            assert_eq!(operation.phase, Phase::Failed);
            assert!(!operation.claimed);
            assert!(operation.detail.contains(reason));
            assert_eq!(store.service(invalid)?.state, "failed");
        }
        Ok(())
    }

    #[test]
    fn invalid_claimed_reports_fail_without_poisoning_poll() -> Result<()> {
        for case in ["missing", "malformed", "realm", "detail", "phase"] {
            let (_dir, store, pool, [upstream, downstream]) = application_fixture()?;
            let capacity = dependent_application(&store, pool, upstream, downstream)?;
            store.provisioned(
                pending_job(&store, upstream)?,
                deployment_fixture(&store.service(upstream)?),
                None,
            )?;
            let task = store
                .poll(pool, "certificate", &capacity, &[], &[], false)?
                .unwrap();
            let mut report = successful_report(&task, Some("1.test@example.com".into()));
            let reason = match case {
                "missing" => {
                    report.actr_id = None;
                    "has no ActrId"
                }
                "malformed" => {
                    report.actr_id = Some("not-an-id".into());
                    "invalid ActrId"
                }
                "realm" => {
                    report.actr_id = Some("1.other@example.com".into());
                    "another Realm"
                }
                "detail" => {
                    report.detail = "x".repeat(4097);
                    "detail size limit"
                }
                "phase" => {
                    report.phase = Phase::Queued;
                    "invalid operation report phase"
                }
                _ => unreachable!(),
            };
            store.poll(
                pool,
                "certificate",
                &capacity,
                std::slice::from_ref(&report),
                &[],
                true,
            )?;
            let operation = store.operation(task.operation_id)?;
            assert_eq!(operation.phase, Phase::Failed, "case: {case}");
            assert!(operation.detail.contains(reason), "case: {case}");
            assert!(store.service(upstream)?.actr_id.is_none(), "case: {case}");
            store.poll(pool, "certificate", &capacity, &[report], &[], true)?;
        }
        Ok(())
    }

    #[test]
    fn failed_dependency_blocks_downstream_until_it_recovers() -> Result<()> {
        let (_dir, store, pool, [upstream, downstream]) = application_fixture()?;
        let capacity = dependent_application(&store, pool, upstream, downstream)?;
        let child = pending_job(&store, downstream)?;
        assert!(store.dependency_bindings(&child)?.is_none());
        assert_eq!(store.service(downstream)?.state, "pending");

        store.provisioning_failed(pending_job(&store, upstream)?, "index failed".into())?;
        assert!(store.dependency_bindings(&child)?.is_none());
        let blocked = store.service(downstream)?;
        assert_eq!(blocked.state, "blocked");
        assert!(
            blocked
                .dependency_detail
                .as_deref()
                .unwrap()
                .contains("failed")
        );
        assert!(
            store
                .poll(pool, "certificate", &capacity, &[], &[], false)?
                .is_none()
        );

        let retry = store.action(upstream, Action::Start, "retry-index")?;
        store.provisioned(retry, deployment_fixture(&store.service(upstream)?), None)?;
        let task = store
            .poll(pool, "certificate", &capacity, &[], &[], false)?
            .unwrap();
        assert_eq!(task.service_id, upstream);
        let actr_id = "1.test@example.com".to_owned();
        let ready = WorkloadObservation {
            service_id: upstream,
            revision: task.revision,
            health: WorkloadHealth::Ready,
            reason: None,
        };
        let report = successful_report(&task, Some(actr_id.clone()));
        assert!(
            store
                .poll(pool, "certificate", &capacity, &[report], &[ready], false)?
                .is_none()
        );
        assert_eq!(
            store.dependency_bindings(&child)?.unwrap()["index"].target,
            actr_id
        );
        store.provisioned(
            child.clone(),
            deployment_fixture(&store.service(downstream)?),
            None,
        )?;
        let task = store
            .poll(pool, "certificate", &capacity, &[], &[], false)?
            .unwrap();
        assert_eq!(task.operation_id, child.id);
        assert_eq!(task.service_id, downstream);
        assert_eq!(task.deployment.dependencies["index"].target, actr_id);
        let report = successful_report(&task, Some("2.test@example.com".into()));
        assert!(
            store
                .poll(pool, "certificate", &capacity, &[report], &[], false)?
                .is_none()
        );
        assert_eq!(store.service(downstream)?.state, "running");
        Ok(())
    }

    #[test]
    fn start_completion_supersedes_pending_health_but_not_later_failures() -> Result<()> {
        let (_dir, store, pool, [id, dependent]) = application_fixture()?;
        let capacity = dependent_application(&store, pool, id, dependent)?;
        store.provisioned(
            pending_job(&store, id)?,
            deployment_fixture(&store.service(id)?),
            None,
        )?;
        let task = store
            .poll(pool, "certificate", &capacity, &[], &[], false)?
            .unwrap();
        let sample = WorkloadObservation {
            service_id: id,
            revision: task.revision,
            health: WorkloadHealth::NotReady,
            reason: Some("systemd unit is activating (start)".into()),
        };
        let poll = |reports: &[Report], sample: &WorkloadObservation| {
            store.poll(
                pool,
                "certificate",
                &capacity,
                reports,
                std::slice::from_ref(sample),
                true,
            )?;
            Ok::<_, anyhow::Error>(store.service(id)?.workload_health(now()).0)
        };
        assert_eq!(poll(&[], &sample)?, WorkloadHealth::Unknown);
        let success = successful_report(&task, Some("1.test@example.com".into()));
        assert_eq!(
            poll(std::slice::from_ref(&success), &sample)?,
            WorkloadHealth::Unknown
        );
        assert_eq!(store.service(id)?.state, "running");
        let ready = WorkloadObservation {
            health: WorkloadHealth::Ready,
            reason: None,
            ..sample.clone()
        };
        assert_eq!(poll(&[], &ready)?, WorkloadHealth::Ready);
        let failed = WorkloadObservation {
            reason: Some("process exited".into()),
            ..sample
        };
        // A replayed success cannot erase a subsequent negative observation.
        assert_eq!(poll(&[success], &failed)?, WorkloadHealth::NotReady);
        assert_eq!(poll(&[], &ready)?, WorkloadHealth::Ready);
        Ok(())
    }

    #[test]
    fn unhealthy_dependency_blocks_dispatch_until_restart_is_ready() -> Result<()> {
        let (_dir, store, pool, [upstream, downstream]) = application_fixture()?;
        let capacity = dependent_application(&store, pool, upstream, downstream)?;
        let poll = |reports: &[Report], observations: &[WorkloadObservation]| {
            store.poll(pool, "certificate", &capacity, reports, observations, false)
        };
        store.provisioned(
            pending_job(&store, upstream)?,
            deployment_fixture(&store.service(upstream)?),
            None,
        )?;
        let start = poll(&[], &[])?.unwrap();
        assert_eq!(start.service_id, upstream);
        let actr_id = "1.test@example.com".to_owned();
        let ready = WorkloadObservation {
            service_id: upstream,
            revision: start.revision,
            health: WorkloadHealth::Ready,
            reason: None,
        };
        let start_report = successful_report(&start, Some(actr_id.clone()));
        assert!(poll(&[start_report], &[])?.is_none());

        let child = pending_job(&store, downstream)?;
        assert!(store.dependency_bindings(&child)?.is_none());
        let waiting = store.service(downstream)?;
        assert_eq!(waiting.state, "pending");
        assert!(
            waiting
                .dependency_detail
                .unwrap()
                .contains("Waiting for health information")
        );
        let request = Uuid::new_v4();
        assert!(store.restart_unhealthy_service(upstream, request).is_err());
        assert!(poll(&[], std::slice::from_ref(&ready))?.is_none());
        assert!(store.restart_unhealthy_service(upstream, request).is_err());
        store.provisioned(
            child.clone(),
            deployment_fixture(&store.service(downstream)?),
            None,
        )?;

        let crashed = WorkloadObservation {
            health: WorkloadHealth::NotReady,
            reason: Some("CrashLoopBackOff".into()),
            ..ready.clone()
        };
        assert!(poll(&[], &[crashed])?.is_none());
        assert_eq!(store.service(upstream)?.state, "running");
        let blocked = store.service(downstream)?;
        assert_eq!(blocked.state, "blocked");
        assert!(
            blocked
                .dependency_detail
                .unwrap()
                .contains("CrashLoopBackOff")
        );

        store.tx(|tx| {
            tx.execute(
                "UPDATE pools SET last_seen=0 WHERE id=?1",
                [pool.to_string()],
            )?;
            Ok(())
        })?;
        assert!(matches!(
            store.restart_unhealthy_service(upstream, request),
            Err(error) if error.to_string().contains("resource pool is offline")
        ));
        assert!(poll(&[], &[])?.is_none());

        let restart = store.restart_unhealthy_service(upstream, request)?;
        assert_eq!(
            store.restart_unhealthy_service(upstream, request)?.id,
            restart.id
        );
        assert!(
            store
                .restart_unhealthy_service(upstream, Uuid::new_v4())
                .is_err()
        );
        let task = poll(&[], &[])?.unwrap();
        assert_eq!(task.operation_id, restart.id);
        assert_eq!(task.action, Action::Restart);

        let restart_report = successful_report(&task, Some(actr_id.clone()));
        assert!(poll(&[restart_report], std::slice::from_ref(&ready))?.is_none());
        assert_eq!(store.service(downstream)?.state, "pending");
        let recovered = WorkloadObservation {
            revision: task.revision,
            ..ready
        };
        let task = poll(&[], &[recovered])?.unwrap();
        assert_eq!(task.operation_id, child.id);
        assert_eq!(task.deployment.dependencies["index"].target, actr_id);
        assert!(store.service(downstream)?.dependency_detail.is_none());
        let report = successful_report(&task, Some("2.test@example.com".into()));
        assert!(poll(&[report], &[])?.is_none());
        assert_eq!(store.service(downstream)?.state, "running");
        Ok(())
    }

    fn running_dependent_pair(
        store: &Store,
        pool: Uuid,
        upstream: Uuid,
        downstream: Uuid,
    ) -> Result<Capacity> {
        let capacity = dependent_application(store, pool, upstream, downstream)?;
        for (id, actor) in [
            (upstream, "1.test@example.com"),
            (downstream, "2.test@example.com"),
        ] {
            store.provisioned(
                pending_job(store, id)?,
                deployment_fixture(&store.service(id)?),
                None,
            )?;
            let task = store
                .poll(pool, "certificate", &capacity, &[], &[], false)?
                .context("initial start")?;
            assert_eq!(task.service_id, id);
            let ready = WorkloadObservation {
                service_id: id,
                revision: task.revision,
                health: WorkloadHealth::Ready,
                reason: None,
            };
            let report = successful_report(&task, Some(actor.into()));
            store.poll(pool, "certificate", &capacity, &[report], &[ready], true)?;
            assert_eq!(store.service(id)?.state, "running");
        }
        Ok(capacity)
    }

    #[test]
    fn blocked_start_of_a_stopped_actr_still_requires_agent_cleanup() -> Result<()> {
        let (_dir, store, pool, [upstream, downstream]) = application_fixture()?;
        let capacity = running_dependent_pair(&store, pool, upstream, downstream)?;
        let poll =
            |reports: &[Report]| store.poll(pool, "certificate", &capacity, reports, &[], false);
        for (id, action) in [(downstream, Action::Stop), (upstream, Action::Delete)] {
            store.action(id, action, &id.to_string())?;
            let task = poll(&[])?.context("stop or delete")?;
            assert_eq!((task.service_id, task.action), (id, action));
            assert!(poll(&[successful_report(&task, None)])?.is_none());
        }
        let start = store.action(downstream, Action::Start, "start-again")?;
        assert!(poll(&[])?.is_none());
        assert_eq!(store.service(downstream)?.state, "blocked");
        assert!(!store.operation(start.id)?.claimed);
        let delete = store.action(downstream, Action::Delete, "delete-blocked")?;
        assert_eq!(store.operation(start.id)?.phase, Phase::Canceled);
        assert_eq!(store.service(downstream)?.pool_id, Some(pool));
        let cleanup = poll(&[])?.context("cleanup must bypass the deleted dependency")?;
        assert_eq!(
            (cleanup.operation_id, cleanup.action),
            (delete.id, Action::Delete)
        );
        Ok(())
    }

    #[test]
    fn deleting_a_blocked_dependent_supersedes_its_restart_and_reclaims_capacity() -> Result<()> {
        let (_dir, store, pool, [upstream, downstream]) = application_fixture()?;
        // A replacement requesting the entire pool cannot fit until both actrs are gone.
        let mut replacement = store.service(downstream)?;
        replacement.id = Uuid::new_v4();
        let capacity = running_dependent_pair(&store, pool, upstream, downstream)?;
        replacement.prepared_resources = Some(Resources::from_capacity(&capacity));
        let place_replacement = || store.tx(|tx| check_pool(tx, pool, &replacement));
        let poll =
            |reports: &[Report]| store.poll(pool, "certificate", &capacity, reports, &[], false);

        // The Agent claimed the restart but lost its response. Redelivery must
        // recheck dependencies after the upstream has been destroyed.
        let restart = store.action(downstream, Action::Restart, "restart-consumer")?;
        let old_task = poll(&[])?.context("restart task")?;
        assert_eq!(old_task.operation_id, restart.id);
        store.action(upstream, Action::Delete, "delete-index")?;
        let remove = poll(&[])?.context("upstream cleanup")?;
        assert_eq!(remove.service_id, upstream);
        assert!(poll(&[successful_report(&remove, None)])?.is_none());
        assert_eq!(store.service(upstream)?.state, "deleted");
        let blocked = store.service(downstream)?;
        assert_eq!(blocked.state, "blocked");
        assert!(blocked.actr_id.is_some());
        assert!(
            store
                .cancel_service_deployment(downstream, Uuid::new_v4())
                .is_err()
        );
        for action in [Action::Start, Action::Stop, Action::Restart] {
            assert!(store.action(downstream, action, "invalid").is_err());
        }

        let delete = store.action(downstream, Action::Delete, "delete-consumer")?;
        assert_eq!(
            store
                .action(downstream, Action::Delete, "delete-consumer")?
                .id,
            delete.id
        );
        assert_eq!(delete.revision, restart.revision + 1);
        assert_eq!(store.operation(restart.id)?.phase, Phase::Canceled);
        assert!(store.tx(|tx| Ok(tx.query_row(
            "SELECT task IS NULL FROM operations WHERE id=?1",
            [restart.id.to_string()],
            |row| row.get::<_, bool>(0),
        )?))?);
        let late = successful_report(&old_task, blocked.actr_id);
        let cleanup = poll(std::slice::from_ref(&late))?.context("dependent cleanup")?;
        assert_eq!(cleanup.operation_id, delete.id);
        assert_eq!(cleanup.action, Action::Delete);
        assert_eq!(store.service(downstream)?.state, "pending");
        assert!(place_replacement().is_err());
        assert!(poll(&[successful_report(&cleanup, None)])?.is_none());
        assert_eq!(store.service(downstream)?.state, "retiring");
        store.retired(store.operation(delete.id)?)?;
        assert!(poll(&[late])?.is_none());
        assert_eq!(store.service(downstream)?.state, "deleted");
        place_replacement()
    }

    #[test]
    fn canceling_blocked_service_releases_capacity_and_fences_old_provisioning() -> Result<()> {
        let (_dir, store, pool, [upstream, downstream]) = application_fixture()?;
        let capacity = dependent_application(&store, pool, upstream, downstream)?;
        let child = pending_job(&store, downstream)?;
        store.provisioning_failed(pending_job(&store, upstream)?, "index failed".into())?;
        assert!(store.dependency_bindings(&child)?.is_none());
        assert!(
            store
                .action(downstream, Action::Delete, "not-deployed")
                .is_err()
        );
        let request = Uuid::new_v4();
        let canceled = store.cancel_service_deployment(downstream, request)?;
        assert_eq!(
            store.cancel_service_deployment(downstream, request)?.id,
            canceled.id
        );
        assert_eq!(canceled.phase, Phase::Succeeded);
        let service = store.service(downstream)?;
        assert_eq!(service.state, "canceled");
        assert_eq!(service.pool_id, None);
        assert!(
            store
                .provisioned(child, deployment_fixture(&service), None)
                .is_err()
        );
        let retry = store.action(upstream, Action::Start, "retry-index")?;
        store.provisioned(retry, deployment_fixture(&store.service(upstream)?), None)?;
        let task = store
            .poll(pool, "certificate", &capacity, &[], &[], false)?
            .unwrap();
        assert_eq!(task.service_id, upstream);
        let report = successful_report(&task, Some("1.test@example.com".into()));
        let ready = WorkloadObservation {
            service_id: upstream,
            revision: task.revision,
            health: WorkloadHealth::Ready,
            reason: None,
        };
        assert!(
            store
                .poll(pool, "certificate", &capacity, &[report], &[ready], false)?
                .is_none()
        );
        assert_eq!(store.service(downstream)?.state, "canceled");
        Ok(())
    }

    #[test]
    fn configured_task_delivers_secrets_only_to_agent_and_clears_them_on_shared_realm_delete()
    -> Result<()> {
        let (_dir, store, pool, [upstream, downstream]) = configured_application_fixture()?;
        let capacity = dependent_application(&store, pool, upstream, downstream)?;
        let operation = pending_job(&store, upstream)?;
        store.provisioned(
            operation.clone(),
            deployment_fixture(&store.service(upstream)?),
            None,
        )?;
        let task = store
            .poll(pool, "certificate", &capacity, &[], &[], false)?
            .unwrap();
        let expected = crate::workload_config::test_config();
        assert_eq!(task.deployment.http_terminals, expected.terminals);
        assert_eq!(task.deployment.workload_config.0, expected.values.0);
        store.tx(|tx| {
            let (service, queued): (String, String) = tx.query_row(
                "SELECT s.document, o.task FROM services s JOIN operations o ON s.id = o.service_id WHERE o.id = ?1",
                [operation.id.to_string()],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )?;
            for document in [service, queued] {
                assert!(!document.contains("private-endpoint"));
                assert!(!document.contains("test-credential"));
                assert!(!document.contains("http_terminals"));
            }
            Ok(())
        })?;
        let report = successful_report(&task, Some("1.test@example.com".into()));
        store.poll(pool, "certificate", &capacity, &[report], &[], true)?;
        store.action(upstream, Action::Delete, "delete-configured")?;
        let cleanup = store
            .poll(pool, "certificate", &capacity, &[], &[], false)?
            .unwrap();
        assert_eq!(cleanup.action, Action::Delete);
        assert!(cleanup.deployment.http_terminals.is_empty());
        assert!(cleanup.deployment.workload_config.is_empty());
        store.poll(
            pool,
            "certificate",
            &capacity,
            &[successful_report(&cleanup, None)],
            &[],
            true,
        )?;
        let deleted = store.service(upstream)?;
        assert_eq!(deleted.state, "deleted");
        assert!(deleted.workload_config.is_none());
        Ok(())
    }

    #[test]
    fn queued_but_unclaimed_deployment_is_canceled_without_agent_cleanup() -> Result<()> {
        let (_dir, store, pool, [upstream, downstream]) = configured_application_fixture()?;
        let capacity = dependent_application(&store, pool, upstream, downstream)?;
        store.provisioned(
            pending_job(&store, upstream)?,
            deployment_fixture(&store.service(upstream)?),
            None,
        )?;
        let cancellation = store.cancel_service_deployment(upstream, Uuid::new_v4())?;
        assert_eq!(cancellation.phase, Phase::Succeeded);
        assert_eq!(store.service(upstream)?.pool_id, None);
        assert!(store.service(upstream)?.workload_config.is_none());
        assert!(
            store
                .poll(pool, "certificate", &capacity, &[], &[], false)?
                .is_none()
        );
        Ok(())
    }

    #[test]
    fn claimed_deployment_keeps_budget_until_agent_cleans_up() -> Result<()> {
        let (_dir, store, pool, [upstream, downstream]) = configured_application_fixture()?;
        let capacity = dependent_application(&store, pool, upstream, downstream)?;
        store.provisioned(
            pending_job(&store, upstream)?,
            deployment_fixture(&store.service(upstream)?),
            None,
        )?;
        let start = store
            .poll(pool, "certificate", &capacity, &[], &[], false)?
            .unwrap();
        let cancellation = store.cancel_service_deployment(upstream, Uuid::new_v4())?;
        assert_eq!(store.service(upstream)?.state, "canceling");
        assert_eq!(store.service(upstream)?.pool_id, Some(pool));

        let replay = successful_report(&start, Some("1.test@example.com".into()));
        let cleanup = store
            .poll(pool, "certificate", &capacity, &[replay], &[], false)?
            .unwrap();
        assert_eq!(cleanup.action, Action::Delete);
        assert_eq!(cleanup.operation_id, cancellation.id);
        assert_eq!(store.service(upstream)?.pool_id, Some(pool));
        assert!(store.service(upstream)?.actr_id.is_none());

        let report = successful_report(&cleanup, None);
        assert!(
            store
                .poll(pool, "certificate", &capacity, &[report], &[], false)?
                .is_none()
        );
        assert_eq!(store.service(upstream)?.state, "canceled");
        assert_eq!(store.service(upstream)?.pool_id, None);
        assert!(store.service(upstream)?.workload_config.is_none());
        Ok(())
    }

    #[test]
    fn workload_observation_revokes_readiness_and_rejects_stale_reports() -> Result<()> {
        let (_dir, store, pool, [id, _]) = application_fixture()?;
        store.tx(|tx| {
            let mut service = load_service(tx, id)?;
            service.pool_id = Some(pool);
            service.state = "running".into();
            service.revision = 2;
            service.deployment = Some(deployment_fixture(&service));
            save_service(tx, &service)?;
            let mut sample = WorkloadObservation {
                service_id: id,
                revision: 2,
                health: WorkloadHealth::Ready,
                reason: None,
            };
            apply_observation(tx, pool, &sample, 10)?;
            let health =
                |at| -> Result<WorkloadHealth> { Ok(load_service(tx, id)?.workload_health(at).0) };
            assert_eq!(health(10)?, WorkloadHealth::Ready);
            assert_eq!(health(70)?, WorkloadHealth::Unknown);
            sample.health = WorkloadHealth::NotReady;
            apply_observation(tx, pool, &sample, 20)?;
            assert_eq!(health(20)?, WorkloadHealth::NotReady);
            sample.health = WorkloadHealth::Ready;
            apply_observation(tx, Uuid::new_v4(), &sample, 21)?;
            sample.revision = 1;
            apply_observation(tx, pool, &sample, 22)?;
            assert_eq!(health(22)?, WorkloadHealth::NotReady);
            sample.revision = 2;
            apply_observation(tx, pool, &sample, 23)?;
            assert_eq!(health(23)?, WorkloadHealth::Ready);
            Ok(())
        })
    }

    #[test]
    fn publisher_deployment_records_one_operation_and_rolls_back_an_invalid_pool() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = Store::open(&dir.path().join("asp.db"))?;
        let service = Artifact {
            sha256: "a".repeat(64),
            actor_type: "publisher.example/service@1.0.0".into(),
            public_key: String::new(),
            key_id: String::new(),
        };
        let front = Artifact {
            sha256: "b".repeat(64),
            actor_type: "publisher.example/front@1.0.0".into(),
            ..service.clone()
        };
        let input = StartPublished {
            request_id: Uuid::new_v4(),
            name: "Published service".into(),
            pool_id: Uuid::new_v4(),
            service_digest: service.sha256.clone(),
            front_digest: front.sha256.clone(),
            open: false,
        };
        let package = Package {
            name: service.actor_type.clone(),
            profile: "actr.component/1".into(),
            service,
            front: Some(front),
            publisher_id: None,
        };
        let key = input.request_id.to_string();
        let fingerprint = serde_json::to_string(&input)?;
        assert!(
            store
                .deploy_published(package.clone(), &input, &key, &fingerprint, "afp.example")
                .is_err()
        );
        assert!(store.services()?.is_empty());
        assert!(store.published_deployment(&key, &fingerprint)?.is_none());

        let resources = Resources::for_profile(&package.profile);
        let capacity = Capacity {
            backend: Backend::Vm,
            architecture: "amd64".into(),
            cpu_millis: resources.cpu_millis,
            memory_bytes: resources.memory_bytes,
            storage_bytes: resources.storage_bytes,
            profiles: vec![package.profile.clone()],
            storage_class: None,
            kubernetes: None,
        };
        store.tx(|tx| {
            tx.execute(
                "INSERT INTO pools (id,name,certificate_hash,enabled,capacity,last_seen) VALUES (?1,'Test VM','test-certificate',1,?2,?3)",
                params![
                    input.pool_id.to_string(),
                    serde_json::to_string(&capacity)?,
                    now()
                ],
            )?;
            Ok(())
        })?;
        let first =
            store.deploy_published(package.clone(), &input, &key, &fingerprint, "afp.example")?;
        let retry = store.deploy_published(package, &input, &key, &fingerprint, "afp.example")?;
        assert_eq!(retry.id, first.id);
        assert_eq!(retry.service_id, first.service_id);
        assert_eq!(store.services()?.len(), 1);
        assert_eq!(store.operations()?.len(), 1);
        assert!(
            store
                .published_deployment(&key, "other deployment")
                .is_err()
        );
        let deployed = store.service(first.service_id)?;
        assert_eq!(deployed.pool_id, Some(input.pool_id));
        assert_eq!(
            deployed.realm.as_deref(),
            Some(format!("service-{}@afp.example", deployed.id.simple()).as_str())
        );
        Ok(())
    }

    #[test]
    fn deleting_failed_unprovisioned_standalone_service_releases_capacity() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = Store::open(&dir.path().join("asp.db"))?;
        let pool = Uuid::new_v4();
        let service = Artifact {
            sha256: "a".repeat(64),
            actor_type: "acme.example/echo@1.0.0".into(),
            public_key: String::new(),
            key_id: String::new(),
        };
        let front = Artifact {
            sha256: "b".repeat(64),
            actor_type: "acme.example/echo-front@1.0.0".into(),
            ..service.clone()
        };
        let package = Package {
            name: service.actor_type.clone(),
            profile: "actr.component/1".into(),
            service,
            front: Some(front),
            publisher_id: None,
        };
        let resources = Resources::for_profile(&package.profile);
        let capacity = Capacity {
            backend: Backend::Vm,
            architecture: "amd64".into(),
            cpu_millis: resources.cpu_millis,
            memory_bytes: resources.memory_bytes,
            storage_bytes: resources.storage_bytes,
            profiles: vec![package.profile.clone()],
            storage_class: None,
            kubernetes: None,
        };
        store.tx(|tx| {
            tx.execute(
                "INSERT INTO pools (id,name,certificate_hash,enabled,capacity,last_seen) VALUES (?1,'Single-Slot VM','cert-hash',1,?2,?3)",
                params![pool.to_string(), serde_json::to_string(&capacity)?, now()],
            )?;
            Ok(())
        })?;
        let input = crate::protocol::StartPublished {
            name: "Standalone Echo".into(),
            service_digest: package.service.sha256.clone(),
            front_digest: package.front.as_ref().unwrap().sha256.clone(),
            pool_id: pool,
            open: true,
            request_id: Uuid::new_v4(),
        };
        let provision_op =
            store.deploy_published(package.clone(), &input, "deploy-1", "fp-1", "afp.example")?;
        store.provisioning_failed(provision_op.clone(), "Loran unavailable".into())?;

        // Capacity is still held while the failed Service exists.
        let second = crate::protocol::StartPublished {
            name: "Replacement Echo".into(),
            service_digest: package.service.sha256.clone(),
            front_digest: package.front.as_ref().unwrap().sha256.clone(),
            pool_id: pool,
            open: true,
            request_id: Uuid::new_v4(),
        };
        assert!(
            store
                .deploy_published(package.clone(), &second, "deploy-2", "fp-2", "afp.example")
                .is_err()
        );

        // Deleting the failed unprovisioned standalone Service releases pool capacity immediately
        // and schedules Realm retirement if a Realm name was assigned.
        let delete_op = store.action(provision_op.service_id, Action::Delete, "delete-1")?;
        assert_eq!(delete_op.phase, Phase::Running);
        let deleted = store.service(provision_op.service_id)?;
        assert_eq!(deleted.pool_id, None);
        assert_eq!(deleted.state, "retiring");
        assert_eq!(store.pending_retirement()?.len(), 1);

        // Pool capacity is immediately available for a new standalone Service.
        store.deploy_published(package, &second, "deploy-2", "fp-2", "afp.example")?;

        // Completing retirement transitions the deleted Service to "deleted".
        store.retired(delete_op)?;
        assert_eq!(store.service(provision_op.service_id)?.state, "deleted");
        assert!(store.pending_retirement()?.is_empty());
        Ok(())
    }

    #[test]
    fn canceled_sibling_does_not_block_realm_retirement_and_unclaimed_reports_fail() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = Store::open(&dir.path().join("asp.db"))?;
        let pool = Uuid::new_v4();
        let capacity = Capacity {
            backend: Backend::Vm,
            architecture: "amd64".into(),
            cpu_millis: 4000,
            memory_bytes: 4 * 1024 * 1024 * 1024,
            storage_bytes: 10 * 1024 * 1024 * 1024,
            profiles: vec!["actr.component/1".into()],
            storage_class: None,
            kubernetes: None,
        };
        store.tx(|tx| {
            tx.execute(
                "INSERT INTO pools (id,name,certificate_hash,enabled,capacity,last_seen) VALUES (?1,'VM','cert-hash',1,?2,?3)",
                params![pool.to_string(), serde_json::to_string(&capacity)?, now()],
            )?;
            Ok(())
        })?;
        let mk_service = |name: &str, state: &str, realm: &str, pool_id: Option<Uuid>| Service {
            id: Uuid::new_v4(),
            inline_operation: None,
            name: name.into(),
            package: Package {
                name: "acme.example/svc@1.0.0".into(),
                profile: "actr.component/1".into(),
                service: Artifact {
                    sha256: "a".repeat(64),
                    actor_type: "acme.example/svc@1.0.0".into(),
                    public_key: String::new(),
                    key_id: String::new(),
                },
                front: None,
                publisher_id: None,
            },
            prepared_resources: None,
            workload_config: None,
            state: state.into(),
            pool_id,
            lease_id: None,
            lease_until: None,
            realm: Some(realm.into()),
            application: None,
            deployment: Some(crate::protocol::Deployment {
                realm: realm.into(),
                issuer: "https://issuer.example".into(),
                signaling: "wss://sig.example".into(),
                ice_urls: vec![],
                pool_package_file: None,
                service_href: "https://pub.example/svc.actr".into(),
                package_ref: None,
                open_join: true,
                package: Package {
                    name: "acme.example/svc@1.0.0".into(),
                    profile: "actr.component/1".into(),
                    service: Artifact {
                        sha256: "a".repeat(64),
                        actor_type: "acme.example/svc@1.0.0".into(),
                        public_key: String::new(),
                        key_id: String::new(),
                    },
                    front: None,
                    publisher_id: None,
                },
                profile_sequence: 1,
                realm_profile: None,
                generate_peer_acl: false,
                dependencies: BTreeMap::new(),
                public_https: BTreeMap::new(),
                streaming_https: BTreeMap::new(),
                http_terminals: Default::default(),
                workload_config: Default::default(),
                cpu_millis: 500,
                memory_bytes: 512 * 1024 * 1024,
                storage_bytes: 1024 * 1024 * 1024,
            }),
            actr_id: Some(format!("1@{realm}/1")),
            revision: 1,
            dependency_detail: None,
            observed: None,
        };
        let primary = mk_service("Primary", "running", "app@afp.example", Some(pool));
        let canceled = mk_service("Canceled", "canceled", "app@afp.example", None);
        store.tx(|tx| {
            tx.execute(
                "INSERT INTO services(id, document) VALUES (?1, ?2)",
                params![primary.id.to_string(), serde_json::to_string(&primary)?],
            )?;
            tx.execute(
                "INSERT INTO service_credentials(service_id, key_seed, realm_client, owner_invite) VALUES (?1, NULL, NULL, NULL)",
                [primary.id.to_string()],
            )?;
            tx.execute(
                "INSERT INTO services(id, document) VALUES (?1, ?2)",
                params![canceled.id.to_string(), serde_json::to_string(&canceled)?],
            )?;
            Ok(())
        })?;

        let delete_op = store.action(primary.id, Action::Delete, "del-primary")?;
        // Unclaimed report must be rejected.
        let report = Report {
            operation_id: delete_op.id,
            service_id: primary.id,
            revision: delete_op.revision,
            phase: Phase::Succeeded,
            actr_id: None,
            detail: "premature".into(),
        };
        assert!(
            store
                .poll(
                    pool,
                    "cert-hash",
                    &capacity,
                    std::slice::from_ref(&report),
                    &[],
                    false
                )
                .is_err()
        );

        // Claim the task, then report success; primary must enter "retiring" (ignoring canceled sibling)
        // and release pool_id immediately.
        let claimed = store.poll(pool, "cert-hash", &capacity, &[], &[], false)?;
        assert_eq!(claimed.as_ref().map(|t| t.operation_id), Some(delete_op.id));
        store.poll(pool, "cert-hash", &capacity, &[report], &[], false)?;
        let updated = store.service(primary.id)?;
        assert_eq!(updated.state, "retiring");
        assert_eq!(updated.pool_id, None);
        Ok(())
    }

    #[test]
    fn retrying_unprovisioned_service_with_empty_detail_fails_closed() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = Store::open(&dir.path().join("asp.db"))?;
        let pool = Uuid::new_v4();
        let svc = Service {
            id: Uuid::new_v4(),
            inline_operation: None,
            name: "Unprovisioned".into(),
            package: Package {
                name: "acme.example/svc@1.0.0".into(),
                profile: "actr.component/1".into(),
                service: Artifact {
                    sha256: "a".repeat(64),
                    actor_type: "acme.example/svc@1.0.0".into(),
                    public_key: String::new(),
                    key_id: String::new(),
                },
                front: None,
                publisher_id: None,
            },
            prepared_resources: None,
            workload_config: None,
            state: "failed".into(),
            pool_id: Some(pool),
            lease_id: None,
            lease_until: None,
            realm: Some("svc@afp.example".into()),
            application: None,
            deployment: None,
            actr_id: None,
            revision: 1,
            dependency_detail: None,
            observed: None,
        };
        let capacity = Capacity {
            backend: Backend::Vm,
            architecture: "amd64".into(),
            cpu_millis: 4000,
            memory_bytes: 4 * 1024 * 1024 * 1024,
            storage_bytes: 10 * 1024 * 1024 * 1024,
            profiles: vec!["actr.component/1".into()],
            storage_class: None,
            kubernetes: None,
        };
        let prior_op = Operation {
            from_stopped: false,
            id: Uuid::new_v4(),
            service_id: svc.id,
            revision: 1,
            action: Action::Start,
            phase: Phase::Failed,
            detail: String::new(),
            needs_realm: true,
            claimed: false,
            cancel_deployment: false,
        };
        store.tx(|tx| {
            tx.execute(
                "INSERT INTO pools (id,name,certificate_hash,enabled,capacity,last_seen) VALUES (?1,'VM','cert-hash',1,?2,?3)",
                params![pool.to_string(), serde_json::to_string(&capacity)?, now()],
            )?;
            tx.execute(
                "INSERT INTO services(id, document) VALUES (?1, ?2)",
                params![svc.id.to_string(), serde_json::to_string(&svc)?],
            )?;
            tx.execute(
                "INSERT INTO operations(id, service_id, document, task) VALUES (?1, ?2, ?3, NULL)",
                params![
                    prior_op.id.to_string(),
                    svc.id.to_string(),
                    serde_json::to_string(&prior_op)?
                ],
            )?;
            Ok(())
        })?;
        let retry_op = store.action(svc.id, Action::Start, "retry-empty-detail")?;
        assert_eq!(retry_op.detail, "invite-only");
        Ok(())
    }
}
