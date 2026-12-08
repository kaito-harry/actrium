use std::{
    collections::BTreeMap,
    fs::OpenOptions,
    path::Path,
    sync::Mutex,
    time::{SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, Result, ensure};
use rusqlite::{Connection, OptionalExtension, Transaction, params};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{
    protocol::{
        Action, Artifact, Capacity, Deployment, Package, Phase, Report, Resources, Task,
        WorkloadHealth, WorkloadObservation,
    },
    publishers::{Publisher, PublisherSummary},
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

pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

pub struct Store(Mutex<Connection>);

#[derive(Serialize)]
pub struct Pool {
    pub id: Uuid,
    pub name: String,
    pub enabled: bool,
    pub online: bool,
    pub capacity: Capacity,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct Service {
    pub id: Uuid,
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

impl Service {
    pub fn prepared_resources(&self) -> Resources {
        self.prepared_resources
            .unwrap_or_else(|| Resources::for_profile(&self.package.profile))
    }

    pub(crate) fn workload_health(&self, at: u64) -> (WorkloadHealth, Option<String>, Option<u64>) {
        if let Some(observed) = &self.observed
            && observed.sample.revision == self.revision
            && at
                .checked_sub(observed.received_at)
                .is_some_and(|age| age < WORKLOAD_HEALTH_TTL_SECONDS)
        {
            let health =
                if observed.sample.health == WorkloadHealth::Ready && self.state != "running" {
                    WorkloadHealth::Unknown
                } else {
                    observed.sample.health
                };
            return (
                health,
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
}

type DependencyBindings = BTreeMap<String, actr_protocol::managed_egress::ManagedActrBinding>;

impl Store {
    pub fn open(path: &Path) -> Result<Self> {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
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
            "PRAGMA journal_mode=WAL;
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
             CREATE TABLE IF NOT EXISTS services (id TEXT PRIMARY KEY, document TEXT NOT NULL);
             CREATE TABLE IF NOT EXISTS operations (
                 id TEXT PRIMARY KEY, service_id TEXT NOT NULL REFERENCES services(id),
                 document TEXT NOT NULL, task TEXT
             );
             CREATE INDEX IF NOT EXISTS operations_by_service ON operations(service_id);
             CREATE TABLE IF NOT EXISTS package_publishers (
                 id TEXT PRIMARY KEY, name TEXT NOT NULL UNIQUE, origin TEXT NOT NULL UNIQUE,
                 public_key TEXT NOT NULL, key_id TEXT NOT NULL, password TEXT NOT NULL
             );
             CREATE TABLE IF NOT EXISTS service_credentials (
                 service_id TEXT PRIMARY KEY REFERENCES services(id), key_seed BLOB,
                 realm_client TEXT, owner_invite TEXT
             );
             CREATE TABLE IF NOT EXISTS requests (
                 request_key TEXT PRIMARY KEY, fingerprint TEXT NOT NULL, result TEXT NOT NULL
             );",
        )?;
        Ok(Self(Mutex::new(connection)))
    }

    fn tx<T>(&self, run: impl FnOnce(&Transaction<'_>) -> Result<T>) -> Result<T> {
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
            tx.execute(
                "INSERT INTO invitations (token_hash,name,expires) VALUES (?1,?2,?3)",
                params![hash, name, now() + 600],
            )?;
            Ok(())
        })
    }

    pub fn enroll(
        &self,
        token_hash: &str,
        csr: &str,
        capacity: &Capacity,
        issue: impl FnOnce(Uuid) -> Result<(String, String)>,
    ) -> Result<crate::protocol::Enrollment> {
        self.tx(|tx| {
            let (name, expires, existing_csr, response): (String, u64, Option<String>, Option<String>) = tx.query_row(
                "SELECT name,expires,csr,response FROM invitations WHERE token_hash=?1",
                [token_hash], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
            ).optional()?.context("invalid invitation")?;
            ensure!(expires > now(), "invitation has expired");
            if let Some(response) = response {
                ensure!(existing_csr.as_deref() == Some(csr), "invitation has already been used");
                return Ok(serde_json::from_str(&response)?);
            }
            let id = Uuid::new_v4();
            let (certificate, certificate_hash) = issue(id)?;
            let enrollment = crate::protocol::Enrollment { pool_id: id, certificate };
            tx.execute("INSERT INTO pools (id,name,certificate_hash,capacity,last_seen) VALUES (?1,?2,?3,?4,0)",
                params![id.to_string(), name, certificate_hash, serde_json::to_string(capacity)?])?;
            tx.execute("UPDATE invitations SET csr=?2,response=?3 WHERE token_hash=?1",
                params![token_hash, csr, serde_json::to_string(&enrollment)?])?;
            Ok(enrollment)
        })
    }

    pub fn pools(&self) -> Result<Vec<Pool>> {
        self.tx(|tx| {
            let mut query = tx
                .prepare("SELECT id,name,enabled,capacity,last_seen FROM pools ORDER BY name,id")?;
            let rows = query.query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, bool>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, u64>(4)?,
                ))
            })?;
            rows.map(|row| {
                let (id, name, enabled, capacity, last_seen) = row?;
                Ok(Pool {
                    id: id.parse()?,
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
                    publisher.public_key,
                    entry.key_id,
                    publisher.password
                ],
            )
            .context("could not add Publisher; its name or URL may already be registered")?;
            Ok(())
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
            let (name, url, key_id, public_key, password): (String, String, String, String, String) =
                tx.query_row("SELECT name,origin,key_id,public_key,password FROM package_publishers WHERE id=?1",
                    [id.to_string()], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?, row.get(4)?)))
                    .optional()?.context("unknown actr publisher")?;
            Ok(Publisher {
                summary: PublisherSummary { id, name, url: url.parse()?, key_id },
                public_key, password,
            })
        })
    }

    pub fn prepared(&self, key: &str, fingerprint: &str) -> Result<Option<Service>> {
        self.tx(|tx| {
            request(tx, key, fingerprint)?
                .map(|id| load_service(tx, id.parse()?))
                .transpose()
        })
    }

    pub fn prepare(
        &self,
        package: Package,
        name: String,
        key: &str,
        fingerprint: &str,
    ) -> Result<Service> {
        self.tx(|tx| {
            if let Some(id) = request(tx, key, fingerprint)? {
                return load_service(tx, id.parse()?);
            }
            let service = insert_service(tx, package, name)?;
            remember(tx, key, fingerprint, service.id)?;
            Ok(service)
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
            check_pool(tx, pool, &service)?;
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
                service.pool_id = None;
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
            let mut query =
                tx.prepare("SELECT document FROM operations WHERE task IS NULL ORDER BY rowid")?;
            let rows = query.query_map([], |row| row.get::<_, String>(0))?;
            let mut pending = Vec::new();
            for row in rows {
                let operation: Operation = serde_json::from_str(&row?)?;
                if operation.needs_realm && operation.phase == Phase::Queued {
                    pending.push((load_service(tx, operation.service_id)?, operation));
                }
            }
            Ok(pending)
        })
    }

    pub(crate) fn reserve_application(
        &self,
        operation: Uuid,
        pool: Uuid,
        services: &[ApplicationService],
        hold: ApplicationHold,
    ) -> Result<()> {
        self.tx(|tx| reserve_application_services(tx, operation, pool, services, hold))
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
                "UPDATE services SET document=json_set(document,
                     '$.state', 'available', '$.pool_id', NULL,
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
                tx,
                input.operation_id,
                input.pool_id,
                &services,
                ApplicationHold::Binding,
            )?;
            let mut primary = None;
            for placement in services {
                let mut service = load_service(tx, placement.id)?;
                service.package.front = None;
                service.application = Some(Application {
                    signed_profile: Some(input.realm_profile.clone()),
                    generate_peer_acl: true,
                    dependencies: placement.dependencies,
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
            service.deployment = Some(deployment);
            operation.needs_realm = false;
            operation.phase = Phase::WaitingForAgent;
            operation.detail = "Realm Profile verified; waiting for the assigned Agent".into();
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
        self.action_with_policy(id, action, key, false)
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
        )
    }

    fn action_with_policy(
        &self,
        id: Uuid,
        action: Action,
        key: &str,
        require_unhealthy: bool,
    ) -> Result<Operation> {
        self.tx(|tx| {
            let fingerprint = format!("{action:?}:{id}");
            if let Some(id) = request(tx, key, &fingerprint)? {
                return load_operation(tx, id.parse()?);
            }
            let mut service = load_service(tx, id)?;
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
                ensure!(last_seen.is_some_and(recent), "Service resource pool is offline");
            }
            ensure!(matches!(service.state.as_str(), "running" | "stopped" | "failed"), "Service has no completed deployment action");
            ensure!(
                action != Action::Start || matches!(service.state.as_str(), "stopped" | "failed"),
                "only stopped or failed Services can be started"
            );
            if service.deployment.is_none() {
                ensure!(service.state == "failed" && action == Action::Start, "Service has not been provisioned");
                let prior: String = tx.query_row(
                    "SELECT document FROM operations WHERE service_id=?1 ORDER BY rowid DESC LIMIT 1",
                    [id.to_string()], |row| row.get(0),
                )?;
                let previous: Operation = serde_json::from_str(&prior)?;
                let mut operation = begin_operation(tx, &mut service, action)?;
                operation.needs_realm = true;
                operation.detail = previous.detail.lines().next().unwrap_or("open").into();
                save_operation(tx, &operation)?;
                remember(tx, key, &fingerprint, operation.id)?;
                return Ok(operation);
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
            let raw: String = tx.query_row(
                "SELECT document FROM operations WHERE service_id=?1 ORDER BY rowid DESC LIMIT 1",
                [id.to_string()],
                |row| row.get(0),
            )?;
            let mut active: Operation = serde_json::from_str(&raw)?;
            let needs_cleanup = active.claimed
                || active.phase == Phase::Running
                || active.cancel_deployment
                // Older journals or an earlier failed start can have left resources.
                || (service.revision > 1 && service.deployment.is_some())
                || (active.phase == Phase::Failed && service.deployment.is_some());
            active.phase = Phase::Canceled;
            active.detail = "Deployment canceled by administrator".into();
            tx.execute(
                "UPDATE operations SET task=NULL WHERE id=?1",
                [active.id.to_string()],
            )?;
            save_operation(tx, &active)?;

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

    pub fn poll(
        &self,
        pool: Uuid,
        certificate: &str,
        capacity: &Capacity,
        reports: &[Report],
        observations: &[WorkloadObservation],
        busy: bool,
    ) -> Result<Option<Task>> {
        self.tx(|tx| {
            let (enabled, prior): (bool, String) = tx
                .query_row(
                    "SELECT enabled,capacity FROM pools WHERE id=?1 AND certificate_hash=?2",
                    params![pool.to_string(), certificate],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .optional()?
                .context("Agent certificate is not registered for this resource pool")?;
            let prior: Capacity = serde_json::from_str(&prior)?;
            ensure!(
                prior.backend == capacity.backend,
                "resource pool backend changed"
            );
            tx.execute(
                "UPDATE pools SET capacity=?2,last_seen=?3 WHERE id=?1",
                params![pool.to_string(), serde_json::to_string(capacity)?, now()],
            )?;
            for report in reports {
                apply_report(tx, pool, report)?;
            }
            for observation in observations {
                apply_observation(tx, pool, observation, now())?;
            }
            if busy {
                return Ok(None);
            }
            let mut query = tx.prepare(
                "SELECT document,task FROM operations WHERE task IS NOT NULL ORDER BY rowid",
            )?;
            let rows = query.query_map([], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
            })?;
            for row in rows {
                let (document, task) = row?;
                let mut operation: Operation = serde_json::from_str(&document)?;
                if !matches!(
                    operation.phase,
                    Phase::Queued | Phase::WaitingForAgent | Phase::Running
                ) {
                    continue;
                }
                let task: Task = serde_json::from_str(&task)?;
                if task.pool_id != pool {
                    continue;
                }
                let mut service = load_service(tx, task.service_id)?;
                if service.revision != task.revision {
                    continue;
                }
                if !enabled && service.actr_id.is_none() && task.action != Action::Delete {
                    continue;
                }
                if operation.phase != Phase::Running
                    && matches!(task.action, Action::Start | Action::Restart)
                    && check_dependencies(tx, &mut service)?.is_none()
                {
                    continue;
                }
                operation.phase = Phase::Running;
                operation.claimed = true;
                save_operation(tx, &operation)?;
                return Ok(Some(task));
            }
            Ok(None)
        })
    }

    pub fn pending_retirement(&self) -> Result<Vec<(Service, Operation)>> {
        self.tx(|tx| {
            let mut query = tx.prepare("SELECT document FROM operations ORDER BY rowid")?;
            let rows = query.query_map([], |row| row.get::<_, String>(0))?;
            let mut pending = Vec::new();
            for row in rows {
                let operation: Operation = serde_json::from_str(&row?)?;
                if operation.action == Action::Delete && operation.phase == Phase::Running {
                    let service = load_service(tx, operation.service_id)?;
                    if service.state == "retiring" {
                        pending.push((service, operation));
                    }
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
            service.state = "deleted".into();
            tx.execute(
                "DELETE FROM service_credentials WHERE service_id=?1",
                [service.id.to_string()],
            )?;
            operation.phase = Phase::Succeeded;
            operation.detail = "Service data reclaimed and Realm retired".into();
            save_service(tx, &service)?;
            save_operation(tx, &operation)
        })
    }
}

fn recent(last_seen: u64) -> bool {
    last_seen != 0 && now().saturating_sub(last_seen) <= POOL_TIMEOUT_SECONDS
}

fn reserve_application_services(
    tx: &Transaction<'_>,
    operation: Uuid,
    pool: Uuid,
    services: &[ApplicationService],
    hold: ApplicationHold,
) -> Result<()> {
    ensure!(
        request(tx, &format!("application-canceled:{operation}"), "canceled")?.is_none(),
        "Application deployment was canceled"
    );
    let now = now();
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
    if held > 0 {
        ensure!(
            held == placements.len()
                && placements.iter().all(|service| {
                    service.state == "application_reserved"
                        && service.lease_id == Some(operation)
                        && service.pool_id == Some(pool)
                }),
            "operation already holds a different Application reservation"
        );
    }
    for mut service in placements {
        if held == 0 {
            if service.state != "available" || service.deployment.is_some() {
                return Err(PlacementUnavailable(format!(
                    "Prepared Service {} is no longer available",
                    service.name
                ))
                .into());
            }
            check_pool(tx, pool, &service)?;
        }
        service.state = "application_reserved".into();
        service.pool_id = Some(pool);
        service.lease_id = Some(operation);
        // A binding can already have a published Realm, so a reservation replay
        // must preserve it. Only explicit cancellation or dispatch consumes it.
        service.lease_until = match hold {
            ApplicationHold::Binding => None,
            ApplicationHold::Reservation if held == 0 || service.lease_until.is_some() => {
                Some(now + LEASE_SECONDS)
            }
            ApplicationHold::Reservation => None,
        };
        save_service(tx, &service)?;
    }
    Ok(())
}

fn check_pool(tx: &Transaction<'_>, pool: Uuid, selected: &Service) -> Result<()> {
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
    let mut query = tx.prepare("SELECT document FROM services WHERE id <> ?1")?;
    let rows = query.query_map([selected.id.to_string()], |row| row.get::<_, String>(0))?;
    let mut allocated = Resources::default();
    for row in rows {
        let mut service: Service = serde_json::from_str(&row?)?;
        expire(&mut service);
        if service.pool_id == Some(pool) && service.state != "deleted" {
            allocated.reserve(service.resources());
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
    let service = Service {
        id: Uuid::new_v4(),
        name,
        prepared_resources: Some(Resources::for_profile(&package.profile)),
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
    ensure!(
        service.package.front.is_some(),
        "select a matching Front before initialization"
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
    let mut seed = [0u8; 32];
    seed[..16].copy_from_slice(Uuid::new_v4().as_bytes());
    seed[16..].copy_from_slice(Uuid::new_v4().as_bytes());
    tx.execute(
        "INSERT INTO service_credentials (service_id,key_seed) VALUES (?1,?2)",
        params![service.id.to_string(), seed.as_slice()],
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
        service.state = "available".into();
        service.pool_id = None;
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
    service.revision += 1;
    service.state = "pending".into();
    service.dependency_detail = None;
    let operation = Operation {
        id,
        service_id: service.id,
        revision: service.revision,
        action,
        phase: Phase::Queued,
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
    tx.execute(
        "DELETE FROM service_credentials WHERE service_id=?1",
        [service.id.to_string()],
    )?;
    service.state = "canceled".into();
    service.pool_id = None;
    service.deployment = None;
    service.dependency_detail = None;
    service.observed = None;
    Ok(())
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
    ensure!(
        matches!(
            report.phase,
            Phase::Succeeded | Phase::Failed | Phase::Running
        ),
        "invalid operation report phase"
    );
    if report.phase == Phase::Succeeded
        && matches!(operation.action, Action::Start | Action::Restart)
    {
        ensure!(
            report.actr_id.is_some(),
            "running Service report has no ActrId"
        );
    }
    if let Some(actr_id) = &report.actr_id {
        let reported = actr_protocol::ActrId::from_string_repr(actr_id)?;
        ensure!(
            service.realm.as_deref() == Some(reported.realm.as_str()),
            "Agent reported an ActrId from another Realm"
        );
        ensure!(
            service
                .actr_id
                .as_ref()
                .is_none_or(|existing| existing == actr_id),
            "Agent reported a different ActrId"
        );
        service.actr_id = Some(actr_id.clone());
    }
    ensure!(
        report.detail.len() <= 4096,
        "Agent report exceeds detail size limit"
    );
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
    } else if report.phase == Phase::Succeeded && operation.cancel_deployment {
        finish_service_cancellation(tx, &mut service)?;
        operation.detail = "Deployment canceled and reservation released".into();
    } else if report.phase == Phase::Succeeded {
        service.state = match operation.action {
            Action::Start | Action::Restart => "running",
            Action::Stop => "stopped",
            Action::Delete if realm_has_other_services(tx, &service)? => {
                tx.execute(
                    "DELETE FROM service_credentials WHERE service_id=?1",
                    [service.id.to_string()],
                )?;
                operation.detail = "Service resources cleared".into();
                "deleted"
            }
            Action::Delete => {
                operation.phase = Phase::Running;
                operation.detail = "Service resources cleared; retiring Realm".into();
                "retiring"
            }
        }
        .into();
    }
    save_service(tx, &service)?;
    save_operation(tx, &operation)
}

fn realm_has_other_services(tx: &Transaction<'_>, service: &Service) -> Result<bool> {
    Ok(tx.query_row(
        "SELECT EXISTS(
            SELECT 1 FROM services WHERE id != ?1
                AND json_extract(document, '$.realm') = ?2
                AND json_extract(document, '$.state') != 'deleted'
        )",
        params![service.id.to_string(), service.realm],
        |row| row.get(0),
    )?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::{Artifact, Backend, StartPublished};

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
                "INSERT INTO pools VALUES (?1,'Test pool','test-certificate',1,?2,?3)",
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
            cpu_millis: resources.cpu_millis,
            memory_bytes: resources.memory_bytes,
            storage_bytes: resources.storage_bytes,
            profiles: vec!["actr.component/1".into()],
            storage_class: None,
            kubernetes: None,
        };
        let services = store.tx(|tx| {
            tx.execute(
                "INSERT INTO pools VALUES (?1,'Test pool','certificate',1,?2,?3)",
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
                *id = insert_service(tx, package, name.into())?.id;
            }
            Ok(ids)
        })?;
        Ok((dir, store, pool, services))
    }

    fn placement(store: &Store, id: Uuid) -> Result<ApplicationService> {
        Ok(ApplicationService {
            id,
            artifact: store.service(id)?.package.service,
            dependencies: BTreeMap::new(),
        })
    }

    #[test]
    fn application_reservation_is_atomic_under_capacity_contention() -> Result<()> {
        let (_dir, store, pool, [primary, dependency]) = application_fixture()?;
        let request = Uuid::new_v4();
        let failure = store.reserve_application(
            request,
            pool,
            &[placement(&store, primary)?, placement(&store, dependency)?],
            ApplicationHold::Reservation,
        );
        assert!(matches!(failure, Err(error) if error.is::<PlacementUnavailable>()));
        for id in [primary, dependency] {
            let service = store.service(id)?;
            assert_eq!(service.state, "available");
            assert!(service.realm.is_none() && service.lease_id.is_none());
        }

        let start = std::sync::Barrier::new(2);
        let first = placement(&store, primary)?;
        let second = placement(&store, dependency)?;
        let attempt = |service| {
            start.wait();
            store.reserve_application(
                Uuid::new_v4(),
                pool,
                &[service],
                ApplicationHold::Reservation,
            )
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

        let (_dir, store, pool, [primary, dependency]) = application_fixture()?;
        let operation_id = Uuid::new_v4();
        let request = DispatchApplication {
            operation_id,
            service_id: primary,
            dependency_services: BTreeMap::new(),
            pool_id: pool,
            realm_profile: "signed profile".into(),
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
            pool,
            &[placement(&store, primary)?],
            ApplicationHold::Reservation,
        )?;
        assert_eq!(store.service(primary)?.lease_id, Some(operation_id));
        expire_reservation(primary)?;

        store.reserve_application(
            Uuid::new_v4(),
            pool,
            &[placement(&store, dependency)?],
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
        expire_reservation(dependency)?;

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
    fn bound_application_outlives_reservation_and_blocks_other_applications() -> Result<()> {
        let (dir, store, pool, [primary, _]) = application_fixture()?;
        let operation = Uuid::new_v4();
        let selected = || Ok::<_, anyhow::Error>([placement(&store, primary)?]);
        store.reserve_application(operation, pool, &selected()?, ApplicationHold::Reservation)?;
        store.reserve_application(operation, pool, &selected()?, ApplicationHold::Binding)?;
        store.reserve_application(operation, pool, &selected()?, ApplicationHold::Reservation)?;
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
            pool,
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
            pool_id: pool,
            realm_profile: "signed profile".into(),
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
            pool,
            &[placement(&store, primary)?],
            ApplicationHold::Reservation,
        )?;
        assert_eq!(store.service(primary)?.lease_id, Some(contender));
        assert!(store.operations()?.is_empty());
        Ok(())
    }

    fn deployment_fixture(service: &Service) -> Deployment {
        Deployment {
            package: service.package.clone(),
            realm: "test@example.com".into(),
            issuer: String::new(),
            signaling: String::new(),
            ice_urls: Vec::new(),
            service_href: String::new(),
            dependencies: BTreeMap::new(),
            public_https: BTreeMap::new(),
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
                pool_id: pool,
                realm_profile: "signed profile".into(),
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

    #[test]
    fn canceling_blocked_service_releases_capacity_and_fences_old_provisioning() -> Result<()> {
        let (_dir, store, pool, [upstream, downstream]) = application_fixture()?;
        let capacity = dependent_application(&store, pool, upstream, downstream)?;
        let child = pending_job(&store, downstream)?;
        store.provisioning_failed(pending_job(&store, upstream)?, "index failed".into())?;
        assert!(store.dependency_bindings(&child)?.is_none());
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
    fn queued_but_unclaimed_deployment_is_canceled_without_agent_cleanup() -> Result<()> {
        let (_dir, store, pool, [upstream, downstream]) = application_fixture()?;
        let capacity = dependent_application(&store, pool, upstream, downstream)?;
        store.provisioned(
            pending_job(&store, upstream)?,
            deployment_fixture(&store.service(upstream)?),
            None,
        )?;
        let cancellation = store.cancel_service_deployment(upstream, Uuid::new_v4())?;
        assert_eq!(cancellation.phase, Phase::Succeeded);
        assert_eq!(store.service(upstream)?.pool_id, None);
        assert!(
            store
                .poll(pool, "certificate", &capacity, &[], &[], false)?
                .is_none()
        );
        Ok(())
    }

    #[test]
    fn claimed_deployment_keeps_budget_until_agent_cleans_up() -> Result<()> {
        let (_dir, store, pool, [upstream, downstream]) = application_fixture()?;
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
                "INSERT INTO pools VALUES (?1,'Test VM','test-certificate',1,?2,?3)",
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
}
