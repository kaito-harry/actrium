use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    net::IpAddr,
    path::{Path, PathBuf},
    process::Stdio,
    sync::Arc,
    time::Duration,
};

use actr_service_provider::{
    catalog::{validate_digest, verify_artifact},
    protocol::{
        Action, Artifact, Backend, Capacity, Deployment, Enroll, Enrollment, KubernetesCapacity,
        NodeResources, Phase, Poll, Report, Task, WorkloadHealth, WorkloadObservation,
    },
};
use anyhow::{Context, Result, anyhow, ensure};
use clap::{Parser, Subcommand};
use reqwest::{Client, Url};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::{io::AsyncWriteExt, process::Command, sync::watch};
use uuid::Uuid;

const COMMAND_TIMEOUT: Duration = Duration::from_secs(180);
const VM_STATE_DIR: &str = "/var/lib/asp-agent";
const VM_WORKLOAD_CONTROL: &str = "/usr/local/libexec/asp-vm-workload-control";
// The system unit allows a 35-minute cold start, including OCI download.
const VM_START_TIMEOUT: Duration = Duration::from_secs(36 * 60);
// Allow for scheduling and pulling the image before the runtime starts.
const ROLLOUT_TIMEOUT: Duration = Duration::from_secs(240);
const OCI_DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(1200);
const OCI_READINESS_TIMEOUT: Duration = Duration::from_secs(600);
const OCI_ROLLOUT_TIMEOUT: Duration = Duration::from_secs(
    OCI_DOWNLOAD_TIMEOUT.as_secs() + OCI_READINESS_TIMEOUT.as_secs() + ROLLOUT_TIMEOUT.as_secs(),
);

#[derive(Parser)]
struct Cli {
    #[command(subcommand)]
    command: Mode,
}

#[derive(Subcommand)]
enum Mode {
    Run {
        #[arg(long)]
        config: PathBuf,
    },
    Workload {
        #[arg(long)]
        deployment: PathBuf,
        #[arg(long)]
        state: PathBuf,
        #[arg(long, default_value = "/usr/local/bin/actr")]
        actr: PathBuf,
        #[arg(long)]
        systemd_notify: bool,
    },
    Ready {
        #[arg(long, conflicts_with = "ready_file")]
        state: Option<PathBuf>,
        #[arg(long)]
        ready_file: Option<PathBuf>,
    },
    ReadId {
        #[arg(long)]
        ready_file: PathBuf,
    },
}

#[derive(Deserialize)]
struct Config {
    asp_url: Url,
    ca_certificate: PathBuf,
    state: PathBuf,
    invitation_file: Option<PathBuf>,
    capacity: Capacity,
    namespace: Option<String>,
    runtime_image: Option<String>,
    reclaim_verifier: Option<PathBuf>,
    oci_template: Option<PathBuf>,
    kubernetes_oci: Option<KubernetesOci>,
    kubectl: Option<PathBuf>,
    #[serde(default)]
    workload_host_aliases: Vec<HostAlias>,
    #[serde(default = "systemctl")]
    systemctl: PathBuf,
}

#[derive(Deserialize)]
struct KubernetesOci {
    image: String,
    node_hostname: String,
    apparmor_profile: String,
    bootstrap_config_map: String,
}

#[derive(Deserialize, Serialize)]
struct HostAlias {
    ip: IpAddr,
    hostnames: Vec<String>,
}

fn systemctl() -> PathBuf {
    "/usr/bin/systemctl".into()
}

#[derive(Serialize, Deserialize)]
struct RuntimeDeployment<T> {
    #[serde(default)]
    workload_revision: Option<u64>,
    #[serde(default)]
    operation_id: Option<Uuid>,
    #[serde(flatten)]
    deployment: T,
}

fn runtime_deployment(task: &Task) -> RuntimeDeployment<&Deployment> {
    RuntimeDeployment {
        workload_revision: Some(task.revision),
        operation_id: Some(task.operation_id),
        deployment: &task.deployment,
    }
}

#[derive(Serialize, Deserialize)]
struct Journal {
    revision: u64,
    report: Option<Report>,
}

#[derive(Default, Serialize, Deserialize)]
struct Deletion {
    volume: Option<String>,
    claim_uid: Option<String>,
}

async fn capacity(config: &Config) -> Result<Capacity> {
    let mut capacity = config.capacity.clone();
    if capacity.backend == Backend::Vm {
        if let Ok(cpus) = std::thread::available_parallelism() {
            capacity.cpu_millis = capacity.cpu_millis.min(cpus.get() as u64 * 1000);
        }
        if let Ok(stat) = fs::read_to_string("/proc/meminfo") {
            if let Some(kib) = stat.lines().find_map(|line| {
                line.strip_prefix("MemTotal:")?
                    .split_whitespace()
                    .next()?
                    .parse::<u64>()
                    .ok()
            }) {
                capacity.memory_bytes = capacity.memory_bytes.min(kib.saturating_mul(1024));
            }
        }
        return Ok(capacity);
    }
    let nodes: Value =
        serde_json::from_slice(&kube(config, &["get", "nodes", "-o", "json"], None).await?)?;
    let arch = if capacity.architecture == "aarch64" {
        "arm64"
    } else if capacity.architecture == "x86_64" {
        "amd64"
    } else {
        capacity.architecture.as_str()
    };
    let mut observed = KubernetesCapacity::default();
    let mut oci_node_ready = false;
    for node in nodes["items"]
        .as_array()
        .context("missing Kubernetes nodes")?
    {
        let architecture = node["status"]["nodeInfo"]["architecture"]
            .as_str()
            .context("node has no architecture")?;
        let group = observed
            .architectures
            .entry(architecture.into())
            .or_default();
        group.nodes += 1;
        let ready = node["status"]["conditions"]
            .as_array()
            .into_iter()
            .flatten()
            .any(|condition| condition["type"] == "Ready" && condition["status"] == "True");
        if !ready {
            continue;
        }
        let resources = &node["status"]["allocatable"];
        let cpu_quantity = resources["cpu"]
            .as_str()
            .context("node has no allocatable CPU")?;
        let millis = if let Some(value) = cpu_quantity.strip_suffix('m') {
            value.parse::<u64>()?
        } else {
            (cpu_quantity.parse::<f64>()? * 1000.0) as u64
        };
        let memory_quantity = resources["memory"]
            .as_str()
            .context("node has no allocatable memory")?;
        let bytes = ["Ki", "Mi", "Gi", "Ti"]
            .into_iter()
            .enumerate()
            .find_map(|(index, suffix)| {
                memory_quantity
                    .strip_suffix(suffix)
                    .map(|value| (index, value))
            })
            .map(|(index, value)| {
                value
                    .parse::<u64>()
                    .map(|value| value.saturating_mul(1024u64.pow(index as u32 + 1)))
            })
            .unwrap_or_else(|| memory_quantity.parse())?;
        add_node(&mut group.ready, millis, bytes);
        let tainted = node["spec"]["taints"]
            .as_array()
            .into_iter()
            .flatten()
            .any(|taint| matches!(taint["effect"].as_str(), Some("NoSchedule" | "NoExecute")));
        if architecture == arch && !tainted && node["spec"]["unschedulable"] != true {
            add_node(&mut observed.eligible, millis, bytes);
            if let Some(oci) = &config.kubernetes_oci {
                oci_node_ready |=
                    node["metadata"]["labels"]["kubernetes.io/hostname"] == oci.node_hostname;
            }
        }
    }
    capacity.cpu_millis = capacity.cpu_millis.min(observed.eligible.cpu_millis);
    capacity.memory_bytes = capacity.memory_bytes.min(observed.eligible.memory_bytes);
    if !oci_node_ready {
        capacity
            .profiles
            .retain(|profile| profile != "actr.container/1");
    }
    capacity.kubernetes = Some(observed);
    Ok(capacity)
}

fn add_node(total: &mut NodeResources, cpu_millis: u64, memory_bytes: u64) {
    total.nodes += 1;
    total.cpu_millis = total.cpu_millis.saturating_add(cpu_millis);
    total.memory_bytes = total.memory_bytes.saturating_add(memory_bytes);
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .init();
    match Cli::parse().command {
        Mode::Run { config } => run(toml::from_str(&fs::read_to_string(config)?)?).await,
        Mode::Workload {
            deployment,
            state,
            actr,
            systemd_notify,
        } => {
            let source = deployment
                .parent()
                .context("missing deployment directory")?;
            workload(
                serde_json::from_slice(&fs::read(&deployment)?)?,
                &state,
                &actr,
                source,
                systemd_notify,
                std::env::var_os("ASP_WORKLOAD_READY_FILE")
                    .map(PathBuf::from)
                    .unwrap_or_else(|| state.join("ready-actor")),
            )
            .await
        }
        Mode::Ready { state, ready_file } => {
            let path = ready_file
                .or_else(|| state.map(|state| state.join("ready-actor")))
                .context("readiness requires a state directory or ready file")?;
            read_actr_id(&path).map(|_| ())
        }
        Mode::ReadId { ready_file } => {
            println!("{}", read_actr_id(&ready_file)?);
            Ok(())
        }
    }
}

fn private_write(path: &Path, contents: &[u8]) -> Result<()> {
    use std::io::Write;
    let directory = path
        .parent()
        .context("state file has no parent directory")?;
    let mut tmp = tempfile::NamedTempFile::new_in(directory)?;
    tmp.write_all(contents)?;
    tmp.as_file().sync_all()?;
    tmp.persist(path)?;
    fs::File::open(directory)?.sync_all()?;
    Ok(())
}

fn restore_private_key_permissions(directory: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;

    // Some volume mounts widen access to files that already exist. Restore
    // private modes before Hyper reads the existing managed client keys.
    let metadata = match fs::symlink_metadata(directory) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error.into()),
    };
    ensure!(metadata.is_dir(), "managed key storage must be a directory");
    fs::set_permissions(directory, fs::Permissions::from_mode(0o700))?;
    for entry in fs::read_dir(directory)? {
        let entry = entry?;
        let name = entry.file_name();
        let Some(stem) = name.to_str().and_then(|name| name.strip_suffix(".json")) else {
            continue;
        };
        if stem.len() != 64 || !stem.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            continue;
        }
        ensure!(
            entry.file_type()?.is_file(),
            "managed key must be a regular file"
        );
        let file = fs::File::open(entry.path())?;
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

fn https(ca: Option<&Path>, identity: Option<&[u8]>) -> Result<Client> {
    let mut builder = Client::builder()
        .use_rustls_tls()
        .timeout(Duration::from_secs(30))
        .redirect(reqwest::redirect::Policy::none());
    if let Some(ca) = ca {
        for cert in reqwest::Certificate::from_pem_bundle(&fs::read(ca)?)? {
            builder = builder.add_root_certificate(cert);
        }
    }
    if let Some(identity) = identity {
        builder = builder.identity(reqwest::Identity::from_pem(identity)?);
    }
    Ok(builder.build()?)
}

async fn join(config: &Config) -> Result<(Uuid, Client)> {
    let key_path = config.state.join("agent-key.pem");
    let enrollment_path = config.state.join("agent-enrollment.json");
    let private_key = match fs::read_to_string(&key_path) {
        Ok(key) => key,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519)?.serialize_pem();
            private_write(&key_path, key.as_bytes())?;
            key
        }
        Err(error) => return Err(error.into()),
    };
    let enrollment: Enrollment = match fs::read(&enrollment_path) {
        Ok(bytes) => serde_json::from_slice(&bytes)?,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let path = config
                .invitation_file
                .as_ref()
                .context("Agent needs a one-time invitation")?;
            let invitation = fs::read_to_string(path)?.trim().to_owned();
            let key = rcgen::KeyPair::from_pem(&private_key)?;
            let csr = rcgen::CertificateParams::default()
                .serialize_request(&key)?
                .pem()?;
            let response = https(Some(&config.ca_certificate), None)?
                .post(config.asp_url.join("v1/agent/enroll")?)
                .json(&Enroll {
                    invitation,
                    csr,
                    capacity: config.capacity.clone(),
                })
                .send()
                .await?
                .error_for_status()?
                .json()
                .await?;
            private_write(&enrollment_path, &serde_json::to_vec(&response)?)?;
            response
        }
        Err(error) => return Err(error.into()),
    };
    let identity = format!("{}{}", enrollment.certificate, private_key);
    Ok((
        enrollment.pool_id,
        https(Some(&config.ca_certificate), Some(identity.as_bytes()))?,
    ))
}

async fn run(config: Config) -> Result<()> {
    ensure!(
        config.asp_url.scheme() == "https"
            && config.asp_url.path() == "/"
            && config.asp_url.host_str().is_some()
            && config.asp_url.username().is_empty()
            && config.asp_url.password().is_none()
            && config.asp_url.query().is_none()
            && config.asp_url.fragment().is_none(),
        "ASP URL must be an HTTPS origin"
    );
    if config.capacity.backend == Backend::Vm {
        use std::os::unix::fs::PermissionsExt;

        ensure!(
            config.state == Path::new(VM_STATE_DIR),
            "VM Agent state must use the private system unit directory {VM_STATE_DIR}"
        );
        let state = fs::symlink_metadata(&config.state)
            .context("VM Agent state must be provisioned by its systemd system unit")?;
        ensure!(
            state.is_dir() && state.permissions().mode() & 0o077 == 0,
            "VM Agent state must be a private directory"
        );
    }
    fs::create_dir_all(&config.state)?;
    let lock = fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(config.state.join("agent.lock"))?;
    lock.try_lock()
        .context("another Agent already owns this state directory")?;
    fs::create_dir_all(config.state.join("journal"))?;
    if config.capacity.backend == Backend::Kubernetes {
        config
            .namespace
            .as_ref()
            .context("Kubernetes Agent requires a Namespace")?;
        config
            .runtime_image
            .as_ref()
            .context("Kubernetes Agent requires a runtime image")?;
        config
            .capacity
            .storage_class
            .as_ref()
            .context("Kubernetes Agent requires a StorageClass")?;
        config
            .reclaim_verifier
            .as_ref()
            .context("Kubernetes Agent requires a storage backend reclamation verifier")?;
    }
    if config
        .capacity
        .profiles
        .iter()
        .any(|profile| profile == "actr.container/1")
    {
        let template = config
            .oci_template
            .as_ref()
            .context("OCI requires a locally provisioned host configuration")?;
        oci_configuration(template, &"0".repeat(64))?;
        if config.capacity.backend == Backend::Kubernetes {
            let oci = config
                .kubernetes_oci
                .as_ref()
                .context("Kubernetes OCI requires a runtime image, node, AppArmor profile and bootstrap ConfigMap")?;
            ensure!(
                !oci.image.is_empty()
                    && !oci.node_hostname.is_empty()
                    && !oci.apparmor_profile.is_empty()
                    && !oci.bootstrap_config_map.is_empty(),
                "Kubernetes OCI settings must not be empty"
            );
        }
    }
    let (pool_id, client) = loop {
        match join(&config).await {
            Ok(session) => break session,
            Err(error) => {
                tracing::warn!(%error, "Agent enrollment failed");
                tokio::time::sleep(Duration::from_secs(10)).await;
            }
        }
    };
    tracing::info!(%pool_id, "ASP Agent enrolled");
    let endpoint = config.asp_url.join(&format!("v1/agent/{pool_id}/poll"))?;
    let pending_path = config.state.join("pending-report.json");
    let mut report: Option<Report> = match fs::read(&pending_path) {
        Ok(bytes) => Some(serde_json::from_slice(&bytes)?),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(error) => return Err(error.into()),
    };
    let config = Arc::new(config);
    let (samples, mut observations) = watch::channel(None);
    tokio::spawn(observe_workloads(config.clone(), samples));
    loop {
        let capacity = match capacity(&config).await {
            Ok(capacity) => capacity,
            Err(error) => {
                tracing::warn!(%error, "could not observe pool capacity");
                let mut capacity = config.capacity.clone();
                capacity.cpu_millis = 0;
                capacity.memory_bytes = 0;
                capacity
            }
        };
        let response = client
            .post(endpoint.clone())
            .json(&Poll {
                capacity: capacity.clone(),
                reports: report.iter().cloned().collect(),
                observations: fresh_observations(&mut observations),
                busy: false,
            })
            .send()
            .await;
        let response = match response.and_then(reqwest::Response::error_for_status) {
            Ok(response) => response,
            Err(error) => {
                tracing::warn!(%error, "ASP polling failed");
                tokio::time::sleep(Duration::from_secs(5)).await;
                continue;
            }
        };
        let task: Option<Task> = match response.json().await {
            Ok(task) => task,
            Err(error) => {
                tracing::warn!(%error, "invalid ASP response");
                tokio::time::sleep(Duration::from_secs(5)).await;
                continue;
            }
        };
        if report.take().is_some() {
            fs::remove_file(&pending_path)?;
        }
        if let Some(task) = task {
            ensure!(
                task.pool_id == pool_id,
                "task is assigned to a different resource pool"
            );
            let work = execute(&config, &task);
            tokio::pin!(work);
            let result = loop {
                tokio::select! {
                    result = &mut work => break result?,
                    _ = tokio::time::sleep(Duration::from_secs(25)) => {
                        let heartbeat = client.post(endpoint.clone()).json(&Poll {
                            capacity: capacity.clone(), reports: Vec::new(),
                            observations: fresh_observations(&mut observations), busy: true,
                        }).send();
                        if let Ok(Err(error)) = tokio::time::timeout(Duration::from_secs(5), heartbeat).await {
                            tracing::warn!(%error, "Agent heartbeat failed while executing an operation");
                        }
                    }
                }
            };
            private_write(&pending_path, &serde_json::to_vec(&result)?)?;
            report = Some(result);
        }
    }
}

type ObservationBatch = Option<(tokio::time::Instant, Vec<WorkloadObservation>)>;

fn fresh_observations(
    receiver: &mut watch::Receiver<ObservationBatch>,
) -> Vec<WorkloadObservation> {
    if !receiver.has_changed().unwrap_or(false) {
        return Vec::new();
    }
    receiver
        .borrow_and_update()
        .as_ref()
        .filter(|(time, _)| time.elapsed() < Duration::from_secs(30))
        .map(|(_, observations)| observations.clone())
        .unwrap_or_default()
}

async fn observe_workloads(config: Arc<Config>, samples: watch::Sender<ObservationBatch>) {
    let mut interval = tokio::time::interval(Duration::from_secs(15));
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        interval.tick().await;
        let observe = async {
            match config.capacity.backend {
                Backend::Kubernetes => {
                    let pods = kube(
                        &config,
                        &["get", "pods", "-l", "actrium.io/asp-service", "-o", "json"],
                        None,
                    )
                    .await?;
                    let pods = serde_json::from_slice::<Value>(&pods)?;
                    Ok::<_, anyhow::Error>(
                        pods["items"]
                            .as_array()
                            .context("missing managed Kubernetes Pods")?
                            .iter()
                            .filter_map(observe_pod)
                            .collect(),
                    )
                }
                Backend::Vm => {
                    let units = command(
                        &config.systemctl,
                        &[
                            "--system",
                            "show",
                            "--all",
                            "--no-pager",
                            "--property=Id,ActiveState,SubState,MainPID,StatusText",
                            "asp-workload@*.service",
                        ],
                        None,
                    )
                    .await?;
                    Ok(String::from_utf8(units)?
                        .split("\n\n")
                        .filter_map(|unit| observe_vm_unit(unit, &config.state))
                        .collect())
                }
            }
        };
        match tokio::time::timeout(Duration::from_secs(10), observe).await {
            Ok(Ok(observations)) => {
                if samples
                    .send(Some((tokio::time::Instant::now(), observations)))
                    .is_err()
                {
                    return;
                }
            }
            Ok(Err(error)) => tracing::warn!(%error, "could not observe managed Workloads"),
            Err(_) => tracing::warn!("managed Workload observation timed out"),
        }
    }
}

fn observe_pod(pod: &Value) -> Option<WorkloadObservation> {
    let service_id = pod["metadata"]["labels"]["actrium.io/asp-service"]
        .as_str()?
        .parse::<Uuid>()
        .ok()?;
    if pod["metadata"]["name"].as_str()? != format!("asp-{}-0", service_id.simple()) {
        return None;
    }
    let revision = pod["metadata"]["annotations"]["actrium.io/asp-revision"]
        .as_str()?
        .parse()
        .ok()?;
    let ready = pod["metadata"]["deletionTimestamp"].is_null()
        && pod["status"]["conditions"]
            .as_array()
            .is_some_and(|conditions| {
                conditions
                    .iter()
                    .any(|condition| condition["type"] == "Ready" && condition["status"] == "True")
            });
    let reason = pod["status"]["containerStatuses"]
        .as_array()
        .and_then(|containers| {
            containers
                .iter()
                .find(|container| container["name"] == "workload")
        })
        .and_then(|container| container["state"]["waiting"]["reason"].as_str())
        .or_else(|| pod["status"]["reason"].as_str());
    Some(WorkloadObservation {
        service_id,
        revision,
        health: if ready {
            WorkloadHealth::Ready
        } else {
            WorkloadHealth::NotReady
        },
        reason: if ready {
            None
        } else {
            Some(reason.unwrap_or("Pod is not ready").into())
        },
    })
}

fn ready_pod_identity(
    pod: &Value,
    service_id: Uuid,
    revision: u64,
    operation_id: Uuid,
) -> Result<(String, String, u64)> {
    let observation = observe_pod(pod).context("invalid managed Pod")?;
    ensure!(
        observation.service_id == service_id
            && observation.revision == revision
            && observation.health == WorkloadHealth::Ready,
        "Pod is not ready for this deployment revision"
    );
    ensure!(
        pod["metadata"]["annotations"]["actrium.io/asp-operation"] == operation_id.to_string(),
        "Pod belongs to a different deployment operation"
    );
    let container = pod["status"]["containerStatuses"]
        .as_array()
        .and_then(|items| items.iter().find(|item| item["name"] == "workload"))
        .context("missing workload container status")?;
    ensure!(
        container["ready"] == true && container["state"]["running"].is_object(),
        "workload container is not running and ready"
    );
    Ok((
        pod["metadata"]["uid"]
            .as_str()
            .context("Pod has no UID")?
            .into(),
        container["containerID"]
            .as_str()
            .context("container has no ID")?
            .into(),
        container["restartCount"]
            .as_u64()
            .context("container has no restart count")?,
    ))
}

fn vm_ready_status(status: &str) -> Option<(u64, Uuid)> {
    let (revision, operation) = status
        .strip_prefix("ASP_WORKLOAD_READY ")?
        .split_once(' ')?;
    Some((revision.parse().ok()?, operation.parse().ok()?))
}

fn observe_vm_unit(unit: &str, state: &Path) -> Option<WorkloadObservation> {
    let properties: BTreeMap<_, _> = unit
        .lines()
        .filter_map(|line| line.split_once('='))
        .collect();
    let name = properties
        .get("Id")?
        .strip_prefix("asp-workload@")?
        .strip_suffix(".service")?;
    let service_id: Uuid = name.parse().ok()?;
    let status = properties
        .get("StatusText")
        .and_then(|status| vm_ready_status(status));
    let active = *properties.get("ActiveState")?;
    let substate = *properties.get("SubState")?;
    let running = active == "active"
        && substate == "running"
        && properties
            .get("MainPID")
            .and_then(|pid| pid.parse::<u32>().ok())
            .is_some_and(|pid| pid > 0);
    if running {
        let (revision, _) = status?;
        return Some(WorkloadObservation {
            service_id,
            revision,
            health: WorkloadHealth::Ready,
            reason: None,
        });
    }
    let journal = fs::read(state.join("journal").join(format!("{service_id}.json")))
        .ok()
        .and_then(|bytes| serde_json::from_slice::<Journal>(&bytes).ok());
    let revision = journal
        .map(|entry| entry.revision)
        .or_else(|| status.map(|status| status.0))?;
    Some(WorkloadObservation {
        service_id,
        revision,
        health: WorkloadHealth::NotReady,
        reason: Some(format!("systemd unit is {active} ({substate})")),
    })
}

async fn execute(config: &Config, task: &Task) -> Result<Report> {
    let path = config
        .state
        .join("journal")
        .join(format!("{}.json", task.service_id));
    match fs::read(&path) {
        Ok(bytes) => {
            let prior: Journal = serde_json::from_slice(&bytes)?;
            ensure!(
                prior.revision <= task.revision,
                "received an older deployment revision"
            );
            if prior.revision == task.revision {
                if let Some(report) = prior.report {
                    ensure!(
                        report.operation_id == task.operation_id,
                        "revision has already been applied by a different operation"
                    );
                    return Ok(report);
                }
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    private_write(
        &path,
        &serde_json::to_vec(&Journal {
            revision: task.revision,
            report: None,
        })?,
    )?;
    let result = match config.capacity.backend {
        Backend::Vm => vm(config, task).await,
        Backend::Kubernetes => kubernetes(config, task).await,
    };
    let (phase, actr_id, detail) = match result {
        Ok(actr_id) => (
            Phase::Succeeded,
            actr_id,
            format!("{:?} completed", task.action),
        ),
        Err(error) => (Phase::Failed, None, format!("{error:#}")),
    };
    let report = Report {
        operation_id: task.operation_id,
        service_id: task.service_id,
        revision: task.revision,
        phase,
        actr_id,
        detail,
    };
    private_write(
        &path,
        &serde_json::to_vec(&Journal {
            revision: task.revision,
            report: Some(report.clone()),
        })?,
    )?;
    Ok(report)
}

async fn command(path: &Path, args: &[&str], input: Option<Vec<u8>>) -> Result<Vec<u8>> {
    command_with_timeout(path, args, input, COMMAND_TIMEOUT).await
}

async fn command_with_timeout(
    path: &Path,
    args: &[&str],
    input: Option<Vec<u8>>,
    timeout: Duration,
) -> Result<Vec<u8>> {
    let mut child = Command::new(path)
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .stdin(if input.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .kill_on_drop(true)
        .spawn()?;
    if let Some(bytes) = input {
        child
            .stdin
            .take()
            .context("missing subprocess stdin")?
            .write_all(&bytes)
            .await?;
    }
    let output = tokio::time::timeout(timeout, child.wait_with_output()).await??;
    ensure!(
        output.status.success(),
        "{} {} failed ({})",
        path.display(),
        args.first().copied().unwrap_or_default(),
        output.status
    );
    Ok(output.stdout)
}

fn read_actr_id(path: &Path) -> Result<String> {
    let actor = fs::read_to_string(path)?;
    actr_protocol::ActrId::from_string_repr(actor.trim())?;
    Ok(actor.trim().into())
}

async fn control_vm_workload(action: &str, service: Uuid, timeout: Duration) -> Result<()> {
    command_with_timeout(
        Path::new("/usr/bin/sudo"),
        &["-n", VM_WORKLOAD_CONTROL, action, &service.to_string()],
        None,
        timeout,
    )
    .await
    .map(|_| ())
    .with_context(|| format!("could not {action} VM Workload {service}"))
}

async fn vm_unit_properties(config: &Config, unit: &str) -> Result<String> {
    let status = command(
        &config.systemctl,
        &[
            "--system",
            "show",
            "--all",
            "--property=ActiveState,SubState,MainPID,StatusText",
            unit,
        ],
        None,
    )
    .await?;
    Ok(String::from_utf8(status)?)
}

async fn vm(config: &Config, task: &Task) -> Result<Option<String>> {
    let directory = config
        .state
        .join("services")
        .join(task.service_id.to_string());
    match task.action {
        Action::Start | Action::Restart => {
            ensure!(
                config
                    .capacity
                    .profiles
                    .contains(&task.deployment.package.profile),
                "Workload Profile no longer supported"
            );
            fs::create_dir_all(&directory)?;
            private_write(
                &directory.join("deployment.json"),
                &serde_json::to_vec(&runtime_deployment(task))?,
            )?;

            // The system unit passes only these named files as read-only credentials.
            // Empty files represent optional inputs and replace any stale values.
            let realm_client = task
                .realm_client
                .as_ref()
                .map(serde_json::to_vec)
                .transpose()?;
            private_write(
                &directory.join("realm-client.json"),
                realm_client.as_deref().unwrap_or_default(),
            )?;
            let oci = if task.deployment.package.profile == "actr.container/1" {
                let source = config
                    .oci_template
                    .as_ref()
                    .context("missing OCI host configuration")?;
                fs::read(source)?
            } else {
                Vec::new()
            };
            private_write(&directory.join("oci-host.toml"), &oci)?;

            let unit = format!("asp-workload@{}.service", task.service_id);
            let status = vm_unit_properties(config, &unit).await?;
            let revision = status
                .lines()
                .find_map(|line| line.strip_prefix("StatusText=").and_then(vm_ready_status))
                .map(|(revision, _)| revision);
            let live = status.lines().any(|line| {
                matches!(
                    line,
                    "ActiveState=active" | "ActiveState=activating" | "ActiveState=reloading"
                )
            });
            if live && revision != Some(task.revision) {
                // An earlier attempt can have timed out while systemd kept starting it.
                control_vm_workload("stop", task.service_id, COMMAND_TIMEOUT).await?;
            }
            control_vm_workload("start", task.service_id, VM_START_TIMEOUT).await?;
            let status = vm_unit_properties(config, &unit).await?;
            let (revision, operation) = status
                .lines()
                .find_map(|line| line.strip_prefix("StatusText=").and_then(vm_ready_status))
                .context("VM Workload did not report its deployment identity")?;
            ensure!(
                revision == task.revision && operation == task.operation_id,
                "VM Workload reported a different deployment operation"
            );
            ensure!(
                status.lines().any(|line| line == "ActiveState=active")
                    && status.lines().any(|line| line == "SubState=running"),
                "VM Workload is not running"
            );
            let bytes = command_with_timeout(
                Path::new("/usr/bin/sudo"),
                &[
                    "-n",
                    VM_WORKLOAD_CONTROL,
                    "read-ready",
                    &task.service_id.to_string(),
                ],
                None,
                COMMAND_TIMEOUT,
            )
            .await?;
            let actr_id = String::from_utf8(bytes)?.trim().to_owned();
            actr_protocol::ActrId::from_string_repr(&actr_id)?;
            ensure!(
                vm_unit_properties(config, &unit).await? == status,
                "VM Workload changed while reading readiness"
            );
            Ok(Some(actr_id))
        }
        Action::Stop | Action::Delete => {
            control_vm_workload("stop", task.service_id, COMMAND_TIMEOUT).await?;
            if task.action == Action::Delete {
                control_vm_workload("clean", task.service_id, COMMAND_TIMEOUT).await?;
                if directory.exists() {
                    fs::remove_dir_all(&directory)?;
                    fs::File::open(
                        directory
                            .parent()
                            .context("missing Service parent directory")?,
                    )?
                    .sync_all()?;
                }
            }
            Ok(None)
        }
    }
}

#[cfg(target_os = "linux")]
fn notify_systemd_ready(revision: Option<u64>, operation_id: Option<Uuid>) -> Result<()> {
    use std::{
        os::linux::net::SocketAddrExt,
        os::unix::{
            ffi::OsStrExt,
            net::{SocketAddr, UnixDatagram},
        },
    };

    let address =
        std::env::var_os("NOTIFY_SOCKET").context("missing systemd notification socket")?;
    let addr = match address.as_bytes().strip_prefix(b"@") {
        Some(name) => SocketAddr::from_abstract_name(name)?,
        None => SocketAddr::from_pathname(Path::new(&address))?,
    };
    let socket = UnixDatagram::unbound()?;
    let status = match (revision, operation_id) {
        (Some(revision), Some(operation)) => {
            format!("READY=1\nSTATUS=ASP_WORKLOAD_READY {revision} {operation}")
        }
        _ => "READY=1".into(),
    };
    socket.send_to_addr(status.as_bytes(), &addr)?;
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn notify_systemd_ready(_revision: Option<u64>, _operation_id: Option<Uuid>) -> Result<()> {
    Err(anyhow!("systemd readiness requires Linux"))
}

async fn kube(config: &Config, args: &[&str], input: Option<Vec<u8>>) -> Result<Vec<u8>> {
    kube_with_timeout(config, args, input, COMMAND_TIMEOUT).await
}

async fn kube_with_timeout(
    config: &Config,
    args: &[&str],
    input: Option<Vec<u8>>,
    timeout: Duration,
) -> Result<Vec<u8>> {
    let path = config
        .kubectl
        .as_deref()
        .unwrap_or_else(|| Path::new("/usr/local/bin/kubectl"));
    let namespace = config.namespace.as_deref().context("missing Namespace")?;
    let request_timeout = format!("--request-timeout={}s", timeout.as_secs() - 20);
    let mut command_args = vec!["--namespace", namespace, &request_timeout];
    command_args.extend_from_slice(args);
    command_with_timeout(path, &command_args, input, timeout).await
}

async fn kube_get(config: &Config, kind: &str, name: &str) -> Result<Option<Value>> {
    let bytes = kube(
        config,
        &["get", kind, name, "--ignore-not-found", "-o", "json"],
        None,
    )
    .await?;
    if bytes.is_empty() {
        Ok(None)
    } else {
        Ok(Some(serde_json::from_slice(&bytes)?))
    }
}

fn owned(object: &Value, service_id: Uuid) -> Result<()> {
    ensure!(
        object["metadata"]["labels"]["actrium.io/asp-service"].as_str()
            == Some(service_id.to_string().as_str()),
        "Kubernetes object belongs to a different Service"
    );
    Ok(())
}

async fn kubernetes(config: &Config, task: &Task) -> Result<Option<String>> {
    let name = format!("asp-{}", task.service_id.simple());
    let pod = format!("{name}-0");
    for kind in ["statefulset", "pvc", "secret", "service"] {
        if let Some(object) = kube_get(config, kind, &name).await? {
            owned(&object, task.service_id)?;
        }
    }
    if matches!(task.action, Action::Stop | Action::Delete) {
        if kube_get(config, "statefulset", &name).await?.is_some() {
            kube(
                config,
                &["scale", "statefulset", &name, "--replicas=0"],
                None,
            )
            .await?;
            if kube_get(config, "pod", &pod).await?.is_some() {
                kube(
                    config,
                    &[
                        "wait",
                        "--for=delete",
                        &format!("pod/{pod}"),
                        "--timeout=120s",
                    ],
                    None,
                )
                .await?;
            }
        }
        if task.action == Action::Delete {
            let journal = config
                .state
                .join("journal")
                .join(format!("{}.deletion", task.service_id));
            let mut deletion = if journal.exists() {
                serde_json::from_slice(&fs::read(&journal)?)?
            } else {
                Deletion::default()
            };
            if let Some(claim) = kube_get(config, "pvc", &name).await? {
                let uid = claim["metadata"]["uid"]
                    .as_str()
                    .context("PVC has no UID")?;
                ensure!(
                    deletion
                        .claim_uid
                        .as_deref()
                        .is_none_or(|previous| previous == uid),
                    "PVC has been replaced since deletion began"
                );
                deletion.claim_uid = Some(uid.into());
                deletion.volume = claim["spec"]["volumeName"].as_str().map(str::to_owned);
                private_write(&journal, &serde_json::to_vec(&deletion)?)?;
            }
            for kind in ["statefulset", "secret", "service", "pvc"] {
                kube(
                    config,
                    &[
                        "delete",
                        kind,
                        &name,
                        "--ignore-not-found",
                        "--timeout=120s",
                    ],
                    None,
                )
                .await?;
            }
            if let Some(volume) = deletion.volume {
                let verifier = config
                    .reclaim_verifier
                    .as_deref()
                    .context("no backend reclamation verifier")?;
                command(
                    verifier,
                    &[
                        &volume,
                        deletion.claim_uid.as_deref().context("missing PVC UID")?,
                    ],
                    None,
                )
                .await?;
            }
        }
        return Ok(None);
    }
    ensure!(
        config
            .capacity
            .profiles
            .contains(&task.deployment.package.profile),
        "Workload Profile no longer supported"
    );
    let class = config
        .capacity
        .storage_class
        .as_deref()
        .context("missing StorageClass")?;
    let class_object = kube_get(config, "storageclass", class)
        .await?
        .context("StorageClass does not exist")?;
    ensure!(
        class_object["reclaimPolicy"] == "Delete",
        "StorageClass must reclaim underlying storage"
    );
    let labels = json!({"actrium.io/asp-service":task.service_id.to_string()});
    let profile = &task.deployment;
    let generation = if task.action == Action::Restart {
        task.revision.to_string()
    } else {
        kube_get(config, "statefulset", &name)
            .await?
            .and_then(|value| {
                value
                    .pointer("/spec/template/metadata/annotations/actrium.io~1restart")
                    .and_then(Value::as_str)
                    .map(str::to_owned)
            })
            .unwrap_or_else(|| "0".into())
    };
    let image = config
        .runtime_image
        .as_deref()
        .context("missing runtime image")?;
    let architecture = match config.capacity.architecture.as_str() {
        "aarch64" => "arm64",
        "x86_64" => "amd64",
        other => other,
    };
    let mut configuration =
        json!({"deployment.json":serde_json::to_string(&runtime_deployment(task))?});
    if let Some(key) = task.realm_client.as_ref() {
        configuration["realm-client.json"] = serde_json::to_string(key)?.into();
    }
    let is_oci = profile.package.profile == "actr.container/1";
    if is_oci {
        let source = config
            .oci_template
            .as_ref()
            .context("missing OCI host configuration")?;
        configuration["oci-host.toml"] = fs::read_to_string(source)?.into();
    }
    let mut pod_spec = json!({
        "automountServiceAccountToken": false,
        "hostAliases": config.workload_host_aliases,
        "nodeSelector": {"kubernetes.io/arch": architecture},
        "securityContext": {"runAsNonRoot": true, "runAsUser": 10001, "fsGroup": 10001, "fsGroupChangePolicy": "OnRootMismatch"},
        "containers": [{
            "name": "workload", "image": image, "command": ["/usr/local/bin/asp-agent"],
            "args": ["workload", "--deployment", "/config/deployment.json", "--state", "/state"],
            "env": [{"name": "ASP_WORKLOAD_READY_FILE", "value": "/tmp/asp-ready-actor"}],
            "securityContext": {"allowPrivilegeEscalation": false, "capabilities": {"drop": ["ALL"]}},
            "resources": {
                "requests": {"cpu": format!("{}m", profile.cpu_millis), "memory": profile.memory_bytes.to_string()},
                "limits": {"cpu": format!("{}m", profile.cpu_millis), "memory": profile.memory_bytes.to_string()}
            },
            "readinessProbe": {"exec": {"command": ["/usr/local/bin/asp-agent", "ready", "--ready-file", "/tmp/asp-ready-actor"]}},
            "volumeMounts": [
                {"name": "state", "mountPath": "/state"}, {"name": "config", "mountPath": "/config", "readOnly": true}
            ]
        }],
        "volumes": [
            {"name": "state", "persistentVolumeClaim": {"claimName": name}},
            {"name": "config", "secret": {"secretName": name, "defaultMode": 288}}
        ]
    });
    if is_oci {
        let oci = config
            .kubernetes_oci
            .as_ref()
            .context("missing Kubernetes OCI configuration")?;
        pod_spec["nodeSelector"]["kubernetes.io/hostname"] = json!(oci.node_hostname);
        pod_spec["securityContext"]["runAsNonRoot"] = json!(false);
        pod_spec["securityContext"]["runAsUser"] = json!(0);
        let workload = &mut pod_spec["containers"][0];
        workload["image"] = json!(oci.image);
        workload["command"] = json!(["/bin/sh", "/oci-bootstrap/bootstrap.sh"]);
        workload["args"] = json!(["/config/deployment.json", "/state"]);
        workload["securityContext"] = json!({
            "allowPrivilegeEscalation": false,
            "capabilities": {"drop": ["ALL"], "add": ["SYS_ADMIN", "CHOWN", "SETUID", "SETGID", "SETPCAP", "DAC_OVERRIDE"]},
            "appArmorProfile": {"type": "Localhost", "localhostProfile": oci.apparmor_profile},
            "seccompProfile": {"type": "Unconfined"}
        });
        workload["volumeMounts"]
            .as_array_mut()
            .context("missing volume mounts")?
            .push(
                json!({"name": "oci-bootstrap", "mountPath": "/oci-bootstrap", "readOnly": true}),
            );
        pod_spec["volumes"].as_array_mut().context("missing volumes")?.push(
            json!({"name": "oci-bootstrap", "configMap": {"name": oci.bootstrap_config_map, "items": [{"key": "bootstrap.sh", "path": "bootstrap.sh"}]}}),
        );
    }
    let objects = json!({"apiVersion":"v1","kind":"List","items":[
    {"apiVersion":"v1","kind":"Service","metadata":{"name":name,"labels":labels},"spec":{"clusterIP":"None","selector":labels,"ports":[{"name":"placeholder","port":9}]}},
    {"apiVersion":"v1","kind":"PersistentVolumeClaim","metadata":{"name":name,"labels":labels},"spec":{"accessModes":["ReadWriteOnce"],"storageClassName":class,"resources":{"requests":{"storage":profile.storage_bytes.to_string()}}}},
    {"apiVersion":"v1","kind":"Secret","metadata":{"name":name,"labels":labels},"stringData":configuration},
    {"apiVersion":"apps/v1","kind":"StatefulSet","metadata":{"name":name,"labels":labels},"spec":{
        "replicas":1,"serviceName":name,"selector":{"matchLabels":labels},"template":{
            "metadata":{"labels":labels,"annotations":{"actrium.io/restart":generation,"actrium.io/asp-revision":task.revision.to_string(),"actrium.io/asp-operation":task.operation_id.to_string()}},
            "spec": pod_spec
        }}}]});
    kube(
        config,
        &["apply", "-f", "-"],
        Some(serde_json::to_vec(&objects)?),
    )
    .await?;
    let rollout = if is_oci {
        OCI_ROLLOUT_TIMEOUT
    } else {
        ROLLOUT_TIMEOUT
    };
    kube_with_timeout(
        config,
        &[
            "rollout",
            "status",
            &format!("statefulset/{name}"),
            &format!("--timeout={}s", rollout.as_secs()),
        ],
        None,
        rollout + Duration::from_secs(30),
    )
    .await?;
    let before = kube_get(config, "pod", &pod)
        .await?
        .context("running Pod is missing")?;
    let identity = ready_pod_identity(&before, task.service_id, task.revision, task.operation_id)?;
    let bytes = kube(
        config,
        &[
            "exec",
            &pod,
            "-c",
            "workload",
            "--",
            "/usr/local/bin/asp-agent",
            "read-id",
            "--ready-file",
            "/tmp/asp-ready-actor",
        ],
        None,
    )
    .await?;
    let actor = String::from_utf8(bytes)?.trim().to_owned();
    actr_protocol::ActrId::from_string_repr(&actor)?;
    let after = kube_get(config, "pod", &pod)
        .await?
        .context("running Pod disappeared")?;
    ensure!(
        ready_pod_identity(&after, task.service_id, task.revision, task.operation_id)? == identity,
        "Pod changed while reading readiness"
    );
    let claim = kube_get(config, "pvc", &name)
        .await?
        .context("running workload has no PVC")?;
    let deletion = Deletion {
        volume: Some(
            claim["spec"]["volumeName"]
                .as_str()
                .context("running PVC is unbound")?
                .into(),
        ),
        claim_uid: Some(
            claim["metadata"]["uid"]
                .as_str()
                .context("running PVC has no UID")?
                .into(),
        ),
    };
    let journal = config
        .state
        .join("journal")
        .join(format!("{}.deletion", task.service_id));
    private_write(&journal, &serde_json::to_vec(&deletion)?)?;
    Ok(Some(actor))
}

async fn download(
    client: &Client,
    href: &str,
    path: &Path,
    limit: u64,
    timeout: Duration,
    artifact: &Artifact,
    profile: &str,
) -> Result<()> {
    let url = Url::parse(href)?;
    ensure!(
        url.scheme() == "https" && url.username().is_empty() && url.password().is_none(),
        "package href must use credential-free HTTPS"
    );
    let mut response = client
        .get(url)
        .timeout(timeout)
        .send()
        .await?
        .error_for_status()?;
    let directory = path.parent().context("invalid package location")?;
    let staged = tempfile::NamedTempFile::new_in(directory)?;
    let mut file = tokio::fs::File::from_std(staged.reopen()?);
    let mut total = 0u64;
    while let Some(chunk) = response.chunk().await? {
        total += chunk.len() as u64;
        ensure!(total <= limit, "package exceeds download limit");
        file.write_all(&chunk).await?;
    }
    file.sync_all().await?;
    drop(file);
    verify_artifact(staged.path(), artifact, Some(profile))
        .context("downloaded Service package failed verification")?;
    staged.persist(path)?;
    Ok(())
}

async fn cache_package(
    client: &Client,
    state: &Path,
    href: &str,
    artifact: &Artifact,
    profile: &str,
    limit: u64,
    timeout: Duration,
) -> Result<PathBuf> {
    validate_digest(&artifact.sha256)?;
    let directory = state.join("packages");
    fs::create_dir_all(&directory)?;
    let target = directory.join(format!("{}.actr", artifact.sha256));
    if verify_artifact(&target, artifact, Some(profile)).is_ok() {
        return Ok(target);
    }
    let legacy = state.join("echo.actr");
    if verify_artifact(&legacy, artifact, Some(profile)).is_ok() {
        fs::rename(&legacy, &target).context("migrate the verified Service package")?;
        return Ok(target);
    }
    download(client, href, &target, limit, timeout, artifact, profile).await?;
    Ok(target)
}

fn oci_configuration(
    path: &Path,
    package_sha256: &str,
) -> Result<(toml::Table, actr_config::OciRuntimeConfig)> {
    let mut template: toml::Table = toml::from_str(&fs::read_to_string(path)?)?;
    template.insert("package-sha256".into(), package_sha256.into());
    let config = toml::Value::Table(template.clone()).try_into()?;
    Ok((template, config))
}

async fn workload(
    runtime_deployment: RuntimeDeployment<Deployment>,
    state: &Path,
    actr: &Path,
    source: &Path,
    systemd_notify: bool,
    ready: PathBuf,
) -> Result<()> {
    let RuntimeDeployment {
        workload_revision,
        operation_id,
        mut deployment,
    } = runtime_deployment;
    let mut acl = None;
    ensure!(
        !deployment.generate_peer_acl || deployment.realm_profile.is_some(),
        "peer ACL generation requires a signed Realm Profile"
    );
    if let Some(document) = &deployment.realm_profile {
        use actr_protocol::app_profile::{AppProfile, AppStatus, MembershipMode};
        // The mutually authenticated ASP verified the signature before persisting this task.
        let profile: AppProfile = serde_json::from_str(document)?;
        ensure!(
            profile.app.name == deployment.realm
                && profile.sequence == deployment.profile_sequence
                && profile.app.status == AppStatus::Active,
            "deployment does not match the signed Realm Profile"
        );
        let selection = profile
            .selection
            .as_ref()
            .context("signed Realm Profile has no packages")?;
        let service = &deployment.package.service;
        let (reference, package) = selection
            .packages
            .iter()
            .filter(|(reference, _)| **reference != selection.front_package)
            .find(|(_, package)| {
                package.fixed_digest() == Some(service.sha256.as_str())
                    && package.r#type == service.actor_type
            })
            .context("signed Realm Profile does not select this Service")?;
        if deployment.generate_peer_acl {
            let peers: BTreeSet<_> = selection
                .packages
                .iter()
                .filter(|(peer, entry)| {
                    *peer != reference
                        && (package.dependencies.values().any(|target| target == *peer)
                            || entry
                                .dependencies
                                .values()
                                .any(|target| target == reference))
                })
                .map(|(_, entry)| &entry.r#type)
                .collect();
            acl = Some(json!({"rules": peers.into_iter().map(|peer| {
                json!({"permission":"allow","type":peer,"realm":"self"})
            }).collect::<Vec<_>>() }));
        }
        ensure!(
            package.dependencies.len() == deployment.dependencies.len()
                && package.dependencies.iter().all(|(alias, reference)| {
                    let target = &selection.packages[reference];
                    deployment.dependencies.get(alias).is_some_and(|binding| {
                        target.fixed_digest() == Some(binding.package_sha256.as_str())
                            && target.r#type == binding.actr_type
                            && actr_protocol::ActrId::from_string_repr(&binding.target)
                                .is_ok_and(|id| id.realm == deployment.realm)
                    })
                }),
            "managed dependency bindings do not match the signed Profile"
        );
        deployment.issuer = profile.issuer.url;
        deployment.signaling = profile
            .provider
            .signaling
            .into_iter()
            .min_by_key(|endpoint| endpoint.priority)
            .context("Realm Profile has no signaling endpoint")?
            .url;
        deployment.ice_urls = profile
            .provider
            .ice
            .into_iter()
            .flat_map(|endpoint| endpoint.urls)
            .collect();
        deployment.service_href = package.href.clone();
        deployment.open_join = profile.policy.membership == MembershipMode::Open;
    }
    fs::create_dir_all(state)?;
    let lock = fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(state.join("workload.lock"))?;
    lock.try_lock()
        .context("another Workload already owns its durable state")?;
    if ready.exists() {
        fs::remove_file(&ready)?;
    }
    let client = https(None, None)?;
    let limit = actr_pack::DEFAULT_MAX_VERIFIED_ENTRY_BYTES as u64;
    let (service_limit, download_timeout) = if deployment.package.profile == "actr.container/1" {
        (deployment.storage_bytes, OCI_DOWNLOAD_TIMEOUT)
    } else {
        (limit, Duration::from_secs(30))
    };
    let package_path = cache_package(
        &client,
        state,
        &deployment.service_href,
        &deployment.package.service,
        &deployment.package.profile,
        service_limit,
        download_timeout,
    )
    .await?;
    let (stun, turn): (Vec<_>, Vec<_>) = deployment
        .ice_urls
        .iter()
        .partition(|url| url.starts_with("stun"));
    let mut config = json!({
        "edition":1, "package":{"path":package_path.strip_prefix(state)?},
        "deployment":{"realm":deployment.realm},
        "issuer_endpoint":{"url":deployment.issuer}, "signaling":{"url":deployment.signaling},
        "webrtc":{"stun_urls":stun,"turn_urls":turn},
        "discovery":{"visible":true},
        "trust":[{"kind":"static","pubkey_b64":deployment.package.service.public_key}]
    });
    if let Some(acl) = acl {
        config["acl"] = acl;
    }
    if deployment.package.profile == "actr.component/1" {
        let data = state.join("workload-data");
        fs::create_dir_all(&data)?;
        config["hyper"] = json!({"wasi_data_dir": data});
    }
    if !deployment.open_join {
        let configured_key = source.join("realm-client.json");
        let key_path = state.join("realm-client.json");
        let contents = fs::read_to_string(configured_key)?;
        let (key, _) = actr_protocol::realm_membership::RealmClientKeyFile::parse(&contents)?;
        ensure!(
            key.realm == deployment.realm && key.issuer == deployment.issuer,
            "managed client key belongs to another Realm"
        );
        private_write(&key_path, contents.as_bytes())?;
        config["deployment"]["realm_client_key"] = serde_json::to_value(key_path)?;
    }
    if deployment.package.profile == "actr.container/1" {
        let local = state.join("oci-host.toml");
        let source = if local.is_file() {
            local
        } else {
            source.join("oci-host.toml")
        };
        let (mut template, oci) = oci_configuration(&source, &deployment.package.service.sha256)?;
        template.insert(
            "memory-limit-bytes".into(),
            oci.memory_limit_bytes
                .min(i64::try_from(deployment.memory_bytes)?)
                .into(),
        );
        template.insert(
            "max-package-bytes".into(),
            i64::try_from(oci.max_package_bytes.min(deployment.storage_bytes))?.into(),
        );
        if let Some(data) = &oci.data {
            fs::create_dir_all(state.join(&data.path))?;
        }
        config["hyper"]["oci"] = serde_json::to_value(template)?;
    }
    let config_path = state.join("actr.toml");
    private_write(&config_path, toml::to_string(&config)?.as_bytes())?;
    let mut runtime = Command::new(actr);
    runtime
        .arg("run")
        .arg("--config")
        .arg(&config_path)
        .arg("--hyper-dir")
        .arg(state.join("hyper"))
        .arg("--managed-ready-file")
        .arg(&ready)
        .env_remove("NOTIFY_SOCKET")
        .env_remove("CREDENTIALS_DIRECTORY")
        .kill_on_drop(true);
    if deployment.package.profile == "actr.component/1" {
        let egress = actr_protocol::managed_egress::ManagedActrEgress {
            realm: deployment.realm,
            source_sha256: deployment.package.service.sha256,
            dependencies: deployment.dependencies,
            public_https: deployment.public_https,
        };
        let path = state.join("managed-egress.json");
        private_write(&path, &serde_json::to_vec(&egress)?)?;
        runtime.arg("--managed-egress-file").arg(path);
    }
    let hyper = state.join("hyper");
    restore_private_key_permissions(&hyper.join("storage/actr-keys"))?;
    if deployment.open_join {
        restore_private_key_permissions(&hyper.join("open-service-clients"))?;
        runtime.arg("--open-join");
    }
    let mut child = runtime.spawn()?;
    let timeout = if deployment.package.profile == "actr.container/1" {
        OCI_READINESS_TIMEOUT
    } else {
        Duration::from_secs(115)
    };
    let start = tokio::time::Instant::now() + timeout;
    loop {
        if read_actr_id(&ready).is_ok() {
            if systemd_notify {
                notify_systemd_ready(workload_revision, operation_id)?;
            }
            break;
        }
        if let Some(status) = child.try_wait()? {
            return Err(anyhow!("Actr Hyper exited before readiness: {status}"));
        }
        ensure!(
            tokio::time::Instant::now() < start,
            "Actr Hyper readiness timed out"
        );
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    #[cfg(unix)]
    let mut terminate = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    #[cfg(unix)]
    let status = tokio::select! {
        status = child.wait() => Some(status?),
        _ = terminate.recv() => {
            if let Some(pid) = child.id() {
                let _ = Command::new("/bin/kill").args(["-TERM", &pid.to_string()]).status().await;
            }
            if tokio::time::timeout(Duration::from_secs(10), child.wait()).await.is_err() {
                child.kill().await?;
            }
            None
        }
    };
    #[cfg(not(unix))]
    let status = Some(child.wait().await?);
    let _ = fs::remove_file(&ready);
    ensure!(
        status.is_none_or(|status| status.success()),
        "Actr Hyper exited unsuccessfully"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn native_package(version: &str) -> (Vec<u8>, Artifact) {
        use base64::{Engine as _, engine::general_purpose::STANDARD};
        use sha2::{Digest, Sha256};

        let key = ed25519_dalek::SigningKey::from_bytes(&[17; 32]);
        let mut manifest = actr_pack::ActrPackageManifest::from_toml(include_str!(
            "../../../actr-pack/tests/fixtures/registration-v2.toml"
        ))
        .unwrap();
        manifest.actr.version = version.into();
        manifest.workload.profile = "actr.native/1".into();
        manifest.workload.entry = "workload/echo.so".into();
        manifest.files[0].path = manifest.workload.entry.clone();
        manifest.files[0].media_type = "application/octet-stream".into();
        let bytes = actr_pack::pack_actr_package(&actr_pack::ActrPackOptions {
            manifest,
            payloads: [("workload/echo.so".into(), b"native fixture".to_vec())].into(),
            signing_key: key.clone(),
        })
        .unwrap();
        let public_key = key.verifying_key().to_bytes();
        let artifact = Artifact {
            sha256: hex::encode(Sha256::digest(&bytes)),
            actor_type: format!("v2-publisher.example/echo@{version}"),
            public_key: STANDARD.encode(public_key),
            key_id: actr_pack::compute_key_id(&public_key),
        };
        (bytes, artifact)
    }

    async fn package_server(
        bytes: Vec<u8>,
        declared_length: usize,
    ) -> (Client, String, tokio::task::JoinHandle<()>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let rcgen::CertifiedKey { cert, signing_key } =
            rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let certificate = cert.pem();
        let key = rustls::pki_types::PrivatePkcs8KeyDer::from(signing_key.serialize_der());
        let config = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert.der().clone()], key.into())
        .unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (socket, _) = listener.accept().await.unwrap();
            let mut stream = tokio_rustls::TlsAcceptor::from(Arc::new(config))
                .accept(socket)
                .await
                .unwrap();
            let mut request = [0u8; 2048];
            stream.read(&mut request).await.unwrap();
            let headers = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                declared_length
            );
            stream.write_all(headers.as_bytes()).await.unwrap();
            stream.write_all(&bytes).await.unwrap();
            stream.shutdown().await.unwrap();
        });
        let client = Client::builder()
            .use_rustls_tls()
            .no_proxy()
            .add_root_certificate(reqwest::Certificate::from_pem(certificate.as_bytes()).unwrap())
            .build()
            .unwrap();
        (
            client,
            format!("https://localhost:{}/package", address.port()),
            server,
        )
    }

    #[tokio::test]
    async fn corrupt_cache_is_replaced_only_after_verified_download() {
        let dir = tempfile::tempdir().unwrap();
        let (old_bytes, old) = native_package("1.0.0");
        let (bytes, artifact) = native_package("1.0.1");
        let cache = dir.path().join("packages");
        fs::create_dir(&cache).unwrap();
        let old_path = cache.join(format!("{}.actr", old.sha256));
        let target = cache.join(format!("{}.actr", artifact.sha256));
        fs::write(&old_path, &old_bytes).unwrap();
        fs::write(&target, b"damaged").unwrap();

        let (client, url, server) = package_server(old_bytes.clone(), old_bytes.len()).await;
        assert!(
            cache_package(
                &client,
                dir.path(),
                &url,
                &artifact,
                "actr.native/1",
                1024 * 1024,
                Duration::from_secs(5)
            )
            .await
            .is_err()
        );
        server.await.unwrap();
        assert_eq!(fs::read(&target).unwrap(), b"damaged");
        assert_eq!(fs::read(&old_path).unwrap(), old_bytes);

        let (client, url, server) =
            package_server(bytes[..bytes.len() / 2].to_vec(), bytes.len()).await;
        assert!(
            cache_package(
                &client,
                dir.path(),
                &url,
                &artifact,
                "actr.native/1",
                1024 * 1024,
                Duration::from_secs(5),
            )
            .await
            .is_err()
        );
        server.await.unwrap();
        assert_eq!(fs::read(&target).unwrap(), b"damaged");

        let (client, url, server) = package_server(bytes.clone(), bytes.len()).await;
        let result = cache_package(
            &client,
            dir.path(),
            &url,
            &artifact,
            "actr.native/1",
            1024 * 1024,
            Duration::from_secs(5),
        )
        .await
        .unwrap();
        server.await.unwrap();
        assert_eq!(result, target);
        assert_eq!(fs::read(&target).unwrap(), bytes);
        assert_eq!(fs::read(old_path).unwrap(), old_bytes);

        let reused = cache_package(
            &client,
            dir.path(),
            "http://invalid",
            &artifact,
            "actr.native/1",
            1024 * 1024,
            Duration::from_secs(1),
        )
        .await
        .unwrap();
        assert_eq!(reused, target);
    }

    #[tokio::test]
    async fn verified_legacy_package_is_migrated_and_reused() {
        let dir = tempfile::tempdir().unwrap();
        let (bytes, artifact) = native_package("1.0.0");
        fs::write(dir.path().join("echo.actr"), &bytes).unwrap();
        let client = Client::new();
        let target = cache_package(
            &client,
            dir.path(),
            "http://invalid",
            &artifact,
            "actr.native/1",
            1024 * 1024,
            Duration::from_secs(1),
        )
        .await
        .unwrap();
        assert_eq!(
            target,
            dir.path()
                .join("packages")
                .join(format!("{}.actr", artifact.sha256))
        );
        assert_eq!(fs::read(&target).unwrap(), bytes);
        assert!(!dir.path().join("echo.actr").exists());
    }

    #[tokio::test]
    async fn damaged_or_old_packages_are_not_used_after_download_failure() {
        let dir = tempfile::tempdir().unwrap();
        let (old_bytes, old) = native_package("1.0.0");
        let (_, current) = native_package("1.0.1");
        let cache = dir.path().join("packages");
        fs::create_dir(&cache).unwrap();
        let old_path = cache.join(format!("{}.actr", old.sha256));
        let target = cache.join(format!("{}.actr", current.sha256));
        fs::write(&old_path, &old_bytes).unwrap();
        fs::write(&target, b"damaged").unwrap();
        let error = cache_package(
            &Client::new(),
            dir.path(),
            "http://invalid",
            &current,
            "actr.native/1",
            1024 * 1024,
            Duration::from_secs(1),
        )
        .await;
        assert!(error.is_err());
        assert_eq!(fs::read(old_path).unwrap(), old_bytes);
        assert_eq!(fs::read(target).unwrap(), b"damaged");
    }

    #[tokio::test]
    async fn cached_package_must_match_profile_and_safe_digest() {
        let dir = tempfile::tempdir().unwrap();
        let (bytes, mut artifact) = native_package("1.0.0");
        let cache = dir.path().join("packages");
        fs::create_dir(&cache).unwrap();
        fs::write(cache.join(format!("{}.actr", artifact.sha256)), bytes).unwrap();
        let client = Client::new();
        assert!(
            cache_package(
                &client,
                dir.path(),
                "http://invalid",
                &artifact,
                "actr.component/1",
                1024 * 1024,
                Duration::from_secs(1),
            )
            .await
            .is_err()
        );
        artifact.sha256 = "../escape".into();
        assert!(
            cache_package(
                &client,
                dir.path(),
                "http://invalid",
                &artifact,
                "actr.native/1",
                1024 * 1024,
                Duration::from_secs(1),
            )
            .await
            .is_err()
        );
    }

    #[test]
    fn pod_crash_or_termination_revokes_workload_readiness() {
        let id = Uuid::new_v4();
        let mut pod = json!({
            "metadata": {
                "name": format!("asp-{}-0", id.simple()),
                "labels": {"actrium.io/asp-service": id.to_string()},
                "annotations": {"actrium.io/asp-revision": "7"}
            },
            "status": {"conditions": [{"type": "Ready", "status": "True"}]}
        });
        let ready = observe_pod(&pod).unwrap();
        assert_eq!(
            (ready.service_id, ready.revision, ready.health),
            (id, 7, WorkloadHealth::Ready)
        );
        pod["metadata"]["deletionTimestamp"] = json!("2026-12-07T00:00:00Z");
        assert_eq!(observe_pod(&pod).unwrap().health, WorkloadHealth::NotReady);
        pod["metadata"]["deletionTimestamp"] = Value::Null;
        pod["status"]["conditions"][0]["status"] = json!("False");
        pod["status"]["containerStatuses"] = json!([{
            "name": "workload", "state": {"waiting": {"reason": "CrashLoopBackOff"}}
        }]);
        let crashed = observe_pod(&pod).unwrap();
        assert_eq!(crashed.health, WorkloadHealth::NotReady);
        assert_eq!(crashed.reason.as_deref(), Some("CrashLoopBackOff"));
    }

    #[test]
    fn pod_identity_requires_current_operation_and_running_container() {
        let service = Uuid::new_v4();
        let operation = Uuid::new_v4();
        let mut pod = json!({
            "metadata": {
                "uid": "pod-uid",
                "name": format!("asp-{}-0", service.simple()),
                "labels": {"actrium.io/asp-service": service.to_string()},
                "annotations": {"actrium.io/asp-revision": "7", "actrium.io/asp-operation": operation.to_string()}
            },
            "status": {
                "conditions": [{"type": "Ready", "status": "True"}],
                "containerStatuses": [{"name": "workload", "ready": true, "containerID": "container-1", "restartCount": 0, "state": {"running": {}}}]
            }
        });
        let identity = ready_pod_identity(&pod, service, 7, operation).unwrap();
        assert!(ready_pod_identity(&pod, service, 8, operation).is_err());
        assert!(ready_pod_identity(&pod, service, 7, Uuid::new_v4()).is_err());
        pod["status"]["containerStatuses"][0]["restartCount"] = json!(1);
        assert_ne!(
            ready_pod_identity(&pod, service, 7, operation).unwrap(),
            identity
        );
        pod["status"]["containerStatuses"][0]["ready"] = json!(false);
        assert!(ready_pod_identity(&pod, service, 7, operation).is_err());
    }

    #[test]
    fn systemd_restart_does_not_reuse_stale_ready_status() {
        let state = tempfile::tempdir().unwrap();
        let id = Uuid::new_v4();
        let operation = Uuid::new_v4();
        let unit = format!(
            "Id=asp-workload@{id}.service\nMainPID=42\nStatusText=ASP_WORKLOAD_READY 3 {operation}"
        );
        let restarting = format!("{unit}\nActiveState=activating\nSubState=auto-restart");
        assert_eq!(
            observe_vm_unit(&restarting, state.path()).unwrap().health,
            WorkloadHealth::NotReady
        );
        let ready = format!("{unit}\nActiveState=active\nSubState=running");
        assert_eq!(
            observe_vm_unit(&ready, state.path()).unwrap().health,
            WorkloadHealth::Ready
        );
    }
}
