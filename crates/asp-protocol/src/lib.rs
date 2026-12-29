//! Shared ASP task, deployment, and artifact verification types.

pub mod accelerator;
pub mod artifact;
pub mod authorization;
pub mod boot_evidence;
pub mod local;
pub mod prepositioned;

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Backend {
    Kubernetes,
    Vm,
    Macos,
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

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct Artifact {
    pub sha256: String,
    pub actor_type: String,
    pub public_key: String,
    pub key_id: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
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

/// Submitted instance values can contain credentials.
#[derive(Clone, Default, Deserialize, Serialize)]
#[serde(transparent)]
pub struct WorkloadConfig(pub BTreeMap<String, serde_json::Value>);

impl WorkloadConfig {
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl std::fmt::Debug for WorkloadConfig {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("WorkloadConfig(<redacted>)")
    }
}

#[derive(Deserialize, Serialize)]
pub struct PreparePublished {
    pub request_id: Uuid,
    pub name: String,
    pub service_digest: String,
    /// Registered ASP source. Omission selects the AFP's built-in store.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub publisher_id: Option<Uuid>,
    pub pool_id: Uuid,
    pub resources: Resources,
    #[serde(default, skip_serializing_if = "WorkloadConfig::is_empty")]
    pub workload_config: WorkloadConfig,
}

/// Deployment values for one non-Front package, keyed by template reference.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct InlineService {
    pub service_digest: String,
    /// Select a registered source per service without changing legacy fingerprints.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub publisher_id: Option<Uuid>,
    pub pool_id: Uuid,
    pub resources: Resources,
    #[serde(default)]
    pub workload_config: WorkloadConfig,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct InlineApplication {
    pub request_id: Uuid,
    pub name: String,
    pub template_id: String,
    /// Console freezes the package selection under a per-operation snapshot.
    #[serde(default)]
    pub snapshot_id: Option<String>,
    pub services: BTreeMap<String, InlineService>,
    pub owner_device_public_key: String,
    /// Base64 Ed25519 proof of possession for a directly registered Open Owner.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_device_signature: Option<String>,
    /// Open Join still requires the creating Owner to authorize the deployment.
    /// Omit false so pre-existing inline request fingerprints remain valid.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub open: bool,
    #[serde(default)]
    pub connection_overrides: Option<actr_protocol::app_profile::ConnectionOverrides>,
    #[serde(default, skip_serializing_if = "no_observability_overrides")]
    pub observability: Option<actr_protocol::app_profile::ObservabilityOverrides>,
}

#[derive(Deserialize, Serialize)]
pub struct InlineBindings {
    pub service_id: Uuid,
    pub dependency_services: BTreeMap<String, Uuid>,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CreatePublishedApplication {
    pub request_id: Uuid,
    pub name: String,
    pub template_id: String,
    pub service_id: Uuid,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub dependency_services: BTreeMap<String, Uuid>,
    pub open: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_device_public_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_device_signature: Option<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub use_afp_owner: bool,
    #[serde(default, skip_serializing_if = "no_connection_overrides")]
    pub connection_overrides: Option<actr_protocol::app_profile::ConnectionOverrides>,
    #[serde(default, skip_serializing_if = "no_observability_overrides")]
    pub observability: Option<actr_protocol::app_profile::ObservabilityOverrides>,
}

fn no_connection_overrides(
    value: &Option<actr_protocol::app_profile::ConnectionOverrides>,
) -> bool {
    value.as_ref().is_none_or(|overrides| overrides.is_empty())
}

fn no_observability_overrides(
    value: &Option<actr_protocol::app_profile::ObservabilityOverrides>,
) -> bool {
    value.as_ref().is_none_or(|overrides| overrides.is_empty())
}

#[derive(Deserialize, Serialize)]
pub struct DispatchApplication {
    pub operation_id: Uuid,
    pub service_id: Uuid,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub dependency_services: BTreeMap<String, Uuid>,
    pub placements: BTreeMap<Uuid, Uuid>,
    pub realm_profile: String,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub agent_redeems_invite: bool,
}

#[derive(Deserialize, Serialize)]
pub struct PreparedService {
    pub id: Uuid,
    pub name: String,
    pub profile: String,
    pub service_type: String,
    pub service_digest: String,
    pub resources: Resources,
    pub pool_id: Option<Uuid>,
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
    pub backend: Backend,
    pub storage_class: Option<String>,
    pub online: bool,
    pub enabled: bool,
    pub ready_for_tasks: bool,
    pub fresh_asp: bool,
    pub assigned_service_id: Option<Uuid>,
    pub budget: Resources,
    pub allocated: Resources,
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
    #[serde(default)]
    pub pool_id: Option<Uuid>,
    #[serde(default)]
    pub resources: Resources,
    pub name: String,
    pub state: String,
    pub app_id: String,
    pub actr_id: Option<String>,
    pub pool_online: bool,
    pub health: WorkloadHealth,
    pub health_reason: Option<String>,
    pub health_observed_at: Option<u64>,
    pub service_type: String,
    pub service_digest: String,
    pub application_managed: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub agent_redeems_invite: bool,
    pub dependency_service_ids: Vec<Uuid>,
    pub profile_sequence: Option<u64>,
    pub detail: Option<String>,
}

#[derive(Deserialize, Serialize)]
pub struct PendingApplicationDeployment {
    pub operation_id: Uuid,
    pub app_id: String,
    pub retryable: bool,
    pub canceled: bool,
    pub app_active: bool,
    pub creation_failed: bool,
    pub detail: Option<String>,
}

#[derive(Deserialize, Serialize)]
pub struct ManagedInventory {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pool_packages: Vec<prepositioned::PoolPackage>,
    pub provider: String,
    pub pools: Vec<ManagedPool>,
    pub services: Vec<ManagedService>,
    pub prepared_services: Vec<PreparedService>,
    pub pending_applications: Vec<PendingApplicationDeployment>,
}

#[derive(Clone, Deserialize, Serialize)]
pub struct Enroll {
    pub invitation: String,
    pub csr: String,
    pub capacity: Capacity,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pool_id: Option<Uuid>,
}

#[derive(Deserialize, Serialize)]
pub struct RenewEnrollment {
    pub csr: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Enrollment {
    pub pool_id: Uuid,
    pub certificate: String,
    /// Public issuer of `certificate`, delivered over the authenticated ASP connection.
    /// This never replaces the separately configured ASP HTTPS trust anchor.
    pub agent_ca_pem: String,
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
    /// Exact Service reference in the signed Realm selection. A standalone
    /// deployment outside managed applications may omit this field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub package_ref: Option<String>,
    pub package: Package,
    pub realm: String,
    pub issuer: String,
    pub signaling: String,
    pub ice_urls: Vec<String>,
    pub service_href: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pool_package_file: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub dependencies: BTreeMap<String, actr_protocol::managed_egress::ManagedActrBinding>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub public_https: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub streaming_https: BTreeMap<String, actr_protocol::managed_egress::ManagedHttpsStream>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub http_terminals: BTreeMap<String, actr_protocol::managed_egress::ManagedHttpTerminal>,
    #[serde(default, skip_serializing_if = "WorkloadConfig::is_empty")]
    pub workload_config: WorkloadConfig,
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub realm_client: Option<actr_protocol::realm_membership::RealmClientKeyFile>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub agent_redeems_invite: bool,
}

impl Task {
    pub fn managed_scope(
        &self,
        package_ref: &str,
    ) -> actr_protocol::realm_membership::ManagedServiceTask {
        actr_protocol::realm_membership::ManagedServiceTask {
            operation_id: self.operation_id.to_string(),
            service_id: self.service_id.to_string(),
            pool_id: self.pool_id.to_string(),
            revision: self.revision,
            package_ref: package_ref.to_owned(),
        }
    }
}

/// The invitation lives only in the authenticated poll response.
#[derive(Deserialize, Serialize)]
pub struct DeliveredTask {
    #[serde(flatten)]
    pub task: Task,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service_admission: Option<ServiceAdmission>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub direct_deployment: Option<authorization::DirectDeploymentApproval>,
}

#[derive(Deserialize, Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum ServiceAdmission {
    AwaitingInvite,
    JoinRequired {
        package_ref: String,
        invite_id: String,
        service_invite: String,
        expires_at: String,
    },
    Joined {
        package_ref: String,
        key_id: String,
    },
}

#[derive(Deserialize, Serialize)]
pub struct ServiceAdmissionReceipt {
    pub app_id: String,
    pub package_ref: String,
    pub key_id: String,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Phase {
    Queued,
    WaitingForAgent,
    WaitingForInvite,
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

/// A liveness observation only. ASP checks the appraised binding independently.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ReadyBoot {
    pub service_id: Uuid,
    pub host_identity_sha256: [u8; 32],
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Poll {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ready_boot: Option<ReadyBoot>,
    pub capacity: Capacity,
    pub reports: Vec<Report>,
    #[serde(default)]
    pub observations: Vec<WorkloadObservation>,
    #[serde(default)]
    pub busy: bool,
    #[serde(default)]
    pub managed_service_invite_v1: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub fresh_asp_deployment_v1: bool,
}

#[cfg(test)]
mod tests {
    use super::{Backend, CreatePublishedApplication, InlineService, PreparePublished, Resources};
    use serde_json::json;

    // Literal legacy bytes, not generated by the new serializer. Both the
    // Loran dispatch table and its recovery loop use this representation.
    const LEGACY_REQUEST: &str = r#"{"request_id":"00000000-0000-0000-0000-000000000001","name":"Notes","template_id":"notes","service_id":"00000000-0000-0000-0000-000000000002","open":true}"#;

    #[test]
    fn publisher_is_optional_and_part_of_service_replay_identity() {
        let legacy = r#"{"service_digest":"abc","pool_id":"00000000-0000-0000-0000-000000000001","resources":{"cpu_millis":10,"memory_bytes":20,"storage_bytes":30},"workload_config":{}}"#;
        let mut spec: InlineService = serde_json::from_str(legacy).unwrap();
        assert_eq!(serde_json::to_string(&spec).unwrap(), legacy);
        let source = uuid::Uuid::new_v4();
        spec.publisher_id = Some(source);
        let encoded = serde_json::to_string(&spec).unwrap();
        assert_ne!(encoded, legacy);
        let replay: InlineService = serde_json::from_str(&encoded).unwrap();
        assert_eq!(replay.publisher_id, Some(source));
        let mut fields = serde_json::to_value(spec).unwrap();
        fields["publisher_id"] = json!("https://unregistered.example/");
        assert!(serde_json::from_value::<InlineService>(fields.clone()).is_err());
        fields["publisher_id"] = json!(source);
        fields["request_id"] = json!(uuid::Uuid::new_v4());
        fields["name"] = json!("service");
        let mut prepared: PreparePublished = serde_json::from_value(fields).unwrap();
        assert_eq!(prepared.publisher_id, Some(source));
        prepared.publisher_id = None;
        assert!(
            serde_json::to_value(prepared)
                .unwrap()
                .get("publisher_id")
                .is_none()
        );
    }

    #[test]
    fn macos_backend_roundtrips() {
        assert_eq!(serde_json::to_string(&Backend::Macos).unwrap(), "\"macos\"");
        assert_eq!(
            serde_json::from_str::<Backend>("\"macos\"").unwrap(),
            Backend::Macos
        );
    }

    #[test]
    fn managed_connection_noops_preserve_legacy_fingerprint() {
        for overrides in [
            None,
            Some(json!(null)),
            Some(json!({})),
            Some(json!({"issuer_url": null, "signaling_urls": null,
                "stun_urls": null, "turn_urls": null})),
            Some(json!({"signaling_urls": []})),
        ] {
            let mut body: serde_json::Value = serde_json::from_str(LEGACY_REQUEST).unwrap();
            if let Some(overrides) = overrides {
                body["connection_overrides"] = overrides;
            }
            let request: CreatePublishedApplication = serde_json::from_value(body).unwrap();
            assert_eq!(serde_json::to_string(&request).unwrap(), LEGACY_REQUEST);
        }
    }

    #[test]
    fn managed_connection_real_overrides_change_fingerprint_and_roundtrip() {
        for overrides in [
            json!({"issuer_url":"https://provider.example/issuer"}),
            json!({"signaling_urls":["wss://signal.example/ws"]}),
            json!({"stun_urls":[]}),
            json!({"turn_urls":[]}),
        ] {
            let mut body: serde_json::Value = serde_json::from_str(LEGACY_REQUEST).unwrap();
            body["connection_overrides"] = overrides.clone();
            let request: CreatePublishedApplication = serde_json::from_value(body).unwrap();
            let fingerprint = serde_json::to_string(&request).unwrap();
            assert_ne!(fingerprint, LEGACY_REQUEST);
            let replay: CreatePublishedApplication = serde_json::from_str(&fingerprint).unwrap();
            assert_eq!(serde_json::to_string(&replay).unwrap(), fingerprint);
            assert_eq!(
                serde_json::to_value(replay).unwrap()["connection_overrides"],
                overrides
            );
        }
    }

    #[test]
    fn managed_observability_noops_preserve_legacy_fingerprint_and_real_values_roundtrip() {
        for observability in [
            None,
            Some(json!(null)),
            Some(json!({})),
            Some(json!({"enabled": null, "endpoint": null, "logs_enabled": null})),
        ] {
            let mut body: serde_json::Value = serde_json::from_str(LEGACY_REQUEST).unwrap();
            if let Some(observability) = observability {
                body["observability"] = observability;
            }
            let request: CreatePublishedApplication = serde_json::from_value(body).unwrap();
            assert_eq!(serde_json::to_string(&request).unwrap(), LEGACY_REQUEST);
        }

        for observability in [
            json!({"enabled": false}),
            json!({"enabled": true, "endpoint": "otlp+https://otel.example.com"}),
            json!({"enabled": true, "endpoint": "https://otel.example.com:4317", "logs_enabled": true}),
        ] {
            let mut body: serde_json::Value = serde_json::from_str(LEGACY_REQUEST).unwrap();
            body["observability"] = observability.clone();
            let request: CreatePublishedApplication = serde_json::from_value(body).unwrap();
            let fingerprint = serde_json::to_string(&request).unwrap();
            assert_ne!(fingerprint, LEGACY_REQUEST);
            let replay: CreatePublishedApplication = serde_json::from_str(&fingerprint).unwrap();
            assert_eq!(serde_json::to_string(&replay).unwrap(), fingerprint);
            assert_eq!(
                serde_json::to_value(replay).unwrap()["observability"],
                observability
            );
        }
    }

    #[test]
    fn managed_connection_rejects_unknown_and_relay_input() {
        for field in ["relay_url", "wss_relay_url", "typo"] {
            let mut body: serde_json::Value = serde_json::from_str(LEGACY_REQUEST).unwrap();
            body["connection_overrides"] = json!({field: "wss://relay.example/ws"});
            assert!(serde_json::from_value::<CreatePublishedApplication>(body).is_err());
            let mut body: serde_json::Value = serde_json::from_str(LEGACY_REQUEST).unwrap();
            body[field] = json!("wss://relay.example/ws");
            assert!(serde_json::from_value::<CreatePublishedApplication>(body).is_err());
        }
    }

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
