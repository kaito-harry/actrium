use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Backend {
    Kubernetes,
    Vm,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Capacity {
    pub backend: Backend,
    pub architecture: String,
    pub cpu_millis: u64,
    pub memory_bytes: u64,
    pub storage_bytes: u64,
    pub profiles: Vec<String>,
    pub storage_class: Option<String>,
    /// Observed node allocatable resources, before applying the ASP budget.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kubernetes: Option<KubernetesCapacity>,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
pub struct KubernetesCapacity {
    pub architectures: BTreeMap<String, ArchitectureCapacity>,
    pub eligible: NodeResources,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
pub struct ArchitectureCapacity {
    pub nodes: usize,
    pub ready: NodeResources,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
pub struct NodeResources {
    pub nodes: usize,
    pub cpu_millis: u64,
    pub memory_bytes: u64,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct Resources {
    pub cpu_millis: u64,
    pub memory_bytes: u64,
    pub storage_bytes: u64,
}

impl Resources {
    pub fn for_profile(profile: &str) -> Self {
        let storage_gib = if profile == "actr.container/1" { 2 } else { 1 };
        Self {
            cpu_millis: 2000,
            memory_bytes: 4 * 1024 * 1024 * 1024,
            storage_bytes: storage_gib * 1024 * 1024 * 1024,
        }
    }

    pub fn from_deployment(deployment: &Deployment) -> Self {
        Self {
            cpu_millis: deployment.cpu_millis,
            memory_bytes: deployment.memory_bytes,
            storage_bytes: deployment.storage_bytes,
        }
    }

    pub fn reserve(&mut self, other: Self) {
        self.cpu_millis = self.cpu_millis.saturating_add(other.cpu_millis);
        self.memory_bytes = self.memory_bytes.saturating_add(other.memory_bytes);
        self.storage_bytes = self.storage_bytes.saturating_add(other.storage_bytes);
    }

    pub fn remaining(self, reserved: Self) -> Self {
        Self {
            cpu_millis: self.cpu_millis.saturating_sub(reserved.cpu_millis),
            memory_bytes: self.memory_bytes.saturating_sub(reserved.memory_bytes),
            storage_bytes: self.storage_bytes.saturating_sub(reserved.storage_bytes),
        }
    }

    pub fn from_capacity(capacity: &Capacity) -> Self {
        Self {
            cpu_millis: capacity.cpu_millis,
            memory_bytes: capacity.memory_bytes,
            storage_bytes: capacity.storage_bytes,
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Artifact {
    pub sha256: String,
    pub actor_type: String,
    pub public_key: String,
    pub key_id: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Package {
    pub name: String,
    pub profile: String,
    pub service: Artifact,
    pub front: Option<Artifact>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub publisher_id: Option<Uuid>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct PublishedRelease {
    pub artifact: Artifact,
    pub profile: String,
    pub size: u64,
}

#[derive(Deserialize, Serialize)]
pub struct PreparePublished {
    pub request_id: Uuid,
    pub name: String,
    pub service_digest: String,
}

#[derive(Deserialize, Serialize)]
pub struct CreatePublishedApplication {
    pub request_id: Uuid,
    pub name: String,
    pub template_id: String,
    pub service_id: Uuid,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub dependency_services: BTreeMap<String, Uuid>,
    pub pool_id: Uuid,
    pub open: bool,
}

#[derive(Deserialize, Serialize)]
pub struct DispatchApplication {
    pub operation_id: Uuid,
    pub service_id: Uuid,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub dependency_services: BTreeMap<String, Uuid>,
    pub pool_id: Uuid,
    pub realm_profile: String,
}

#[derive(Deserialize, Serialize)]
pub struct PreparedService {
    pub id: Uuid,
    pub name: String,
    pub profile: String,
    pub service_type: String,
    pub service_digest: String,
    pub resources: Resources,
}

#[derive(Deserialize, Serialize)]
pub struct StartPublished {
    pub request_id: Uuid,
    pub name: String,
    pub pool_id: Uuid,
    pub service_digest: String,
    pub front_digest: String,
    pub open: bool,
}

#[derive(Deserialize, Serialize)]
pub struct DeploymentReceipt {
    pub id: Uuid,
    pub service_id: Uuid,
}

#[derive(Deserialize, Serialize)]
pub struct ManagedPool {
    pub id: Uuid,
    pub name: String,
    pub profiles: Vec<String>,
    pub available: Resources,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkloadHealth {
    Ready,
    NotReady,
    #[default]
    Unknown,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct WorkloadObservation {
    pub service_id: Uuid,
    pub revision: u64,
    pub health: WorkloadHealth,
    pub reason: Option<String>,
}

#[derive(Deserialize, Serialize)]
pub struct ManagedService {
    pub id: Uuid,
    pub name: String,
    pub state: String,
    pub realm: String,
    pub actr_id: Option<String>,
    pub pool_online: bool,
    pub health: WorkloadHealth,
    pub health_reason: Option<String>,
    pub health_observed_at: Option<u64>,
    pub service_type: String,
    pub service_digest: String,
    pub application_managed: bool,
    pub dependency_service_ids: Vec<Uuid>,
    pub profile_sequence: Option<u64>,
    pub detail: Option<String>,
}

#[derive(Deserialize, Serialize)]
pub struct PendingApplicationDeployment {
    pub operation_id: Uuid,
    pub realm: String,
    pub retryable: bool,
    pub canceled: bool,
    pub realm_published: bool,
    pub creation_failed: bool,
    pub detail: Option<String>,
}

#[derive(Deserialize, Serialize)]
pub struct ManagedInventory {
    pub provider: String,
    pub pools: Vec<ManagedPool>,
    pub services: Vec<ManagedService>,
    pub prepared_services: Vec<PreparedService>,
    pub pending_applications: Vec<PendingApplicationDeployment>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Enroll {
    pub invitation: String,
    pub csr: String,
    pub capacity: Capacity,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Enrollment {
    pub pool_id: Uuid,
    pub certificate: String,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Action {
    Start,
    Stop,
    Restart,
    Delete,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Deployment {
    pub package: Package,
    pub realm: String,
    pub issuer: String,
    pub signaling: String,
    pub ice_urls: Vec<String>,
    pub service_href: String,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub dependencies: BTreeMap<String, actr_protocol::managed_egress::ManagedActrBinding>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub public_https: BTreeMap<String, String>,
    #[serde(default)]
    pub generate_peer_acl: bool,
    pub open_join: bool,
    pub profile_sequence: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub realm_profile: Option<String>,
    pub cpu_millis: u64,
    pub memory_bytes: u64,
    pub storage_bytes: u64,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Task {
    pub operation_id: Uuid,
    pub pool_id: Uuid,
    pub service_id: Uuid,
    pub revision: u64,
    pub action: Action,
    pub deployment: Deployment,
    pub realm_client: Option<actr_protocol::realm_membership::RealmClientKeyFile>,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Phase {
    Queued,
    WaitingForAgent,
    Running,
    Succeeded,
    Failed,
    Canceled,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Report {
    pub operation_id: Uuid,
    pub service_id: Uuid,
    pub revision: u64,
    pub phase: Phase,
    #[serde(alias = "actor_id")]
    pub actr_id: Option<String>,
    pub detail: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Poll {
    pub capacity: Capacity,
    pub reports: Vec<Report>,
    #[serde(default)]
    pub observations: Vec<WorkloadObservation>,
    #[serde(default)]
    pub busy: bool,
}

#[cfg(test)]
mod tests {
    use super::Resources;

    #[test]
    fn workload_profiles_share_the_default_cpu_and_memory_budget() {
        for (profile, storage_gib) in [
            ("actr.component/1", 1),
            ("actr.native/1", 1),
            ("actr.container/1", 2),
        ] {
            let resources = Resources::for_profile(profile);
            assert_eq!(resources.cpu_millis, 2000);
            assert_eq!(resources.memory_bytes, 4 * 1024 * 1024 * 1024);
            assert_eq!(resources.storage_bytes, storage_gib * 1024 * 1024 * 1024);
        }
    }
}
