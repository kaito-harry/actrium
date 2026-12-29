mod boot_evidence;
mod package_delivery;
mod prepositioned;
pub use package_delivery::PackageDeliveryClient;
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use crate::{
    catalog::Catalog,
    loran::Loran,
    protocol::{
        Action, DeliveredTask, DeploymentReceipt, DispatchApplication, Enroll, Enrollment,
        InlineApplication, InlineBindings, ManagedInventory, ManagedPool, ManagedService, Poll,
        PreparePublished, PreparedService, RenewEnrollment, ServiceAdmission,
        ServiceAdmissionReceipt, StartPublished, Task,
    },
    publishers::{ConsolePublishers, PublisherSummary, PublisherTrust, RegisterPublisher, Release},
    store::{ApplicationService, Operation, Pool, Service, Store, now},
    tls::{
        Listener, PackageProgress, PeerCertificate, PeerSpkiSha256, digest, new_client_certificate,
    },
};
use actr_protocol::realm_membership::MembershipRequest;
use anyhow::{Context, Result, ensure};
use axum::{
    Extension, Json, Router,
    extract::{Path as RoutePath, State},
    http::{HeaderMap, StatusCode, header},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use reqwest::Url;
use serde::Deserialize;
use serde_json::{Value, json};
use subtle::ConstantTimeEq;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

pub struct Config {
    pub listen: SocketAddr,
    pub public_url: Url,
    pub database: PathBuf,
    pub catalog: Option<PathBuf>,
    pub tls_certificate: PathBuf,
    pub tls_private_key: PathBuf,
    pub agent_ca: PathBuf,
    pub agent_ca_key: PathBuf,
    pub loran_url: Url,
    pub loran_password_file: PathBuf,
    pub loran_ca: Option<PathBuf>,
    pub realm_signing_keys: PathBuf,
    pub public_https: BTreeMap<String, BTreeMap<String, String>>,
    pub workload_config_key_file: Option<PathBuf>,
    pub package_delivery: Option<PackageDeliveryClient>,
    pub http_terminals: actr_protocol::managed_egress::ManagedHttpGrants,
    pub realm_domain: String,
}

#[derive(Debug)]
struct PinnedLeafVerifier {
    expected_leaf: rustls::pki_types::CertificateDer<'static>,
    algorithms: rustls::crypto::WebPkiSupportedAlgorithms,
}

impl rustls::client::danger::ServerCertVerifier for PinnedLeafVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> std::result::Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        if end_entity
            .as_ref()
            .ct_eq(self.expected_leaf.as_ref())
            .into()
        {
            Ok(rustls::client::danger::ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::UnknownIssuer,
            ))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}

/// Shared ASP state for the HTTPS listener and the host's authenticated admin routes.
#[derive(Clone)]
pub struct Server {
    state: Shared,
    public_url: Url,
    dispatch_url: Url,
    dispatch_client: reqwest::Client,
}

impl std::fmt::Debug for Server {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Server")
            .field("public_url", &self.public_url())
            .finish_non_exhaustive()
    }
}

struct App {
    store: Store,
    package_delivery: Option<PackageDeliveryClient>,
    catalog: Catalog,
    publishers: ConsolePublishers,
    loran: Loran,
    domain: String,
    asp_audience: Option<String>,
    agent_ca: PathBuf,
    agent_ca_key: PathBuf,
    dispatch_token: String,
    dispatch_cert_fingerprint: String,
    enroll_permits: Arc<tokio::sync::Semaphore>,
    public_https: BTreeMap<String, BTreeMap<String, String>>,
    admission: Arc<dyn ServiceInviteAuthority>,
}

#[async_trait::async_trait]
pub trait ServiceInviteAuthority: Send + Sync {
    async fn offer(&self, task: &Task) -> Result<ServiceAdmission>;
    async fn redeem(
        &self,
        task: &Task,
        proof: &MembershipRequest,
        manifest_digest: &[u8; 32],
    ) -> Result<ServiceAdmissionReceipt>;
    async fn revoke(&self, realm: &str, service: Uuid) -> Result<()>;
}

async fn store_blocking<T: Send + 'static>(
    run: impl FnOnce() -> Result<T> + Send + 'static,
) -> Api<T> {
    tokio::task::spawn_blocking(run)
        .await
        .map_err(anyhow::Error::from)?
        .map_err(ApiError::from)
}

type Shared = Arc<App>;
type Api<T> = Result<T, ApiError>;

pub struct ApiError(StatusCode, String);

impl ApiError {
    pub fn into_parts(self) -> (StatusCode, String) {
        (self.0, self.1)
    }
}

impl From<anyhow::Error> for ApiError {
    fn from(error: anyhow::Error) -> Self {
        let status = if error.is::<crate::store::InlineCapacityUnavailable>() {
            StatusCode::SERVICE_UNAVAILABLE
        } else {
            StatusCode::CONFLICT
        };
        Self(status, error.to_string())
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.0, Json(json!({"error":self.1}))).into_response()
    }
}

fn dispatch_target(public_url: &Url, listen: SocketAddr) -> Result<(Url, SocketAddr)> {
    let ip = match listen.ip() {
        IpAddr::V4(ip) if ip.is_unspecified() => Ipv4Addr::LOCALHOST.into(),
        IpAddr::V6(ip) if ip.is_unspecified() => Ipv6Addr::LOCALHOST.into(),
        ip => ip,
    };
    let mut url = public_url.join("/v1/internal/application-deployments")?;
    // A literal IP bypasses the resolver. DNS hosts remain in the URL for TLS SNI.
    if matches!(url.host(), Some(url::Host::Ipv4(_) | url::Host::Ipv6(_))) {
        url.set_ip_host(ip)
            .map_err(|_| anyhow::anyhow!("invalid internal ASP host"))?;
    }
    // An explicit URL port takes precedence over the resolver's socket port.
    url.set_port(Some(listen.port()))
        .map_err(|_| anyhow::anyhow!("invalid internal ASP port"))?;
    Ok((url, SocketAddr::new(ip, listen.port())))
}

impl Server {
    pub async fn bind(
        config: Config,
        trust: Arc<dyn PublisherTrust>,
        admission: Arc<dyn ServiceInviteAuthority>,
    ) -> Result<(Self, Listener)> {
        ensure!(
            config.public_url.scheme() == "https"
                && config.public_url.path() == "/"
                && config.public_url.query().is_none()
                && config.public_url.fragment().is_none()
                && config.public_url.username().is_empty()
                && config.public_url.password().is_none(),
            "public-url must be the HTTPS origin"
        );
        actr_protocol::uri::parse_realm_name(&format!("echo@{}", config.realm_domain))
            .map_err(anyhow::Error::msg)?;
        let (dispatch_identity_pem, dispatch_cert_fingerprint) =
            crate::tls::new_internal_client_identity(&config.agent_ca, &config.agent_ca_key)?;
        let state = Arc::new(App {
            package_delivery: config.package_delivery,
            store: Store::open(&config.database)?.with_workload_config(
                config.workload_config_key_file.as_deref(),
                config.http_terminals,
            )?,
            catalog: config
                .catalog
                .map(Catalog::load)
                .transpose()?
                .unwrap_or_default()
                .with_cache(config.database.with_extension("packages"))?,
            publishers: ConsolePublishers::new(trust)?,
            loran: Loran::new(
                config.loran_url,
                read_string(&config.loran_password_file)?,
                config.loran_ca.as_deref(),
                serde_json::from_slice(&std::fs::read(config.realm_signing_keys)?)?,
                config.realm_domain.clone(),
                config.public_url.clone(),
            )?,
            domain: config.realm_domain,
            asp_audience: config.public_url.domain().map(str::to_owned),
            agent_ca: config.agent_ca.clone(),
            agent_ca_key: config.agent_ca_key,
            dispatch_token: format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple()),
            dispatch_cert_fingerprint,
            enroll_permits: Arc::new(tokio::sync::Semaphore::new(4)),
            public_https: config.public_https,
            admission,
        });
        let listener = Listener::bind(
            config.listen,
            &config.tls_certificate,
            &config.tls_private_key,
            &config.agent_ca,
        )
        .await?;
        let (dispatch_url, dispatch_addr) =
            dispatch_target(&config.public_url, listener.local_addr()?)?;
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let expected_leaf = crate::tls::certificates(&config.tls_certificate)?
            .into_iter()
            .next()
            .context("server TLS certificate file is empty")?;
        let client_certs = {
            use rustls::pki_types::pem::PemObject;
            rustls::pki_types::CertificateDer::pem_slice_iter(&dispatch_identity_pem)
                .collect::<std::result::Result<Vec<_>, _>>()?
        };
        let client_key = {
            use rustls::pki_types::pem::PemObject;
            rustls::pki_types::PrivateKeyDer::from_pem_slice(&dispatch_identity_pem)?
        };
        let verifier = Arc::new(PinnedLeafVerifier {
            expected_leaf,
            algorithms: provider.signature_verification_algorithms,
        });
        let tls_config = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()?
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_client_auth_cert(client_certs, client_key)?;
        let dispatch_client = reqwest::Client::builder()
            .use_preconfigured_tls(tls_config)
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(75))
            .resolve(
                dispatch_url.host_str().context("ASP origin has no host")?,
                dispatch_addr,
            )
            .build()?;
        Ok((
            Self {
                state,
                public_url: config.public_url,
                dispatch_url,
                dispatch_client,
            },
            listener,
        ))
    }

    pub fn public_url(&self) -> &Url {
        &self.public_url
    }

    pub fn provider(&self) -> &str {
        &self.state.domain
    }

    /// Management routes for a host that applies its own administrator authentication.
    pub fn management_router(&self) -> Router {
        management_routes().with_state(self.state.clone())
    }

    pub async fn serve(self, listener: Listener, cancel: CancellationToken) -> Result<()> {
        tokio::select! {
            result = listener.serve(router(self.state.clone()), cancel) => result,
            () = reconcile(self.state) => Ok(()),
        }
    }
}

fn management_routes() -> Router<Shared> {
    Router::new()
        .route("/dashboard", get(dashboard))
        .route("/publishers", get(publishers).post(register_publisher))
        .route("/publishers/{id}", axum::routing::delete(remove_publisher))
        .route("/publishers/{id}/packages", get(publisher_packages))
        .route("/invitations", post(invite))
        .route(
            "/pools/{id}/recovery-invitations",
            post(invite_pool_recovery),
        )
        .route("/pools/{id}/enable", post(enable))
        .route("/pools/{id}/boot-observation", get(boot_observation))
        .route(
            "/pools/{id}/authorizations",
            axum::routing::put(publish_pool_authorization).layer(
                axum::extract::DefaultBodyLimit::max(
                    asp_protocol::authorization::MAX_DELIVERY_BYTES,
                ),
            ),
        )
        .route("/services", post(prepare))
        .route("/services/{id}", axum::routing::delete(delete_prepared))
        .route("/services/{id}/placement", post(place_prepared))
        .route("/services/{id}/front", post(attach_front))
        .route("/services/{id}/reserve", post(reserve))
        .route("/services/{id}/lease", post(edit_lease))
        .route("/services/{id}/initialize", post(initialize))
        .route("/services/{id}/actions", post(action))
        .route(
            "/services/{id}/desired-state",
            axum::routing::put(desired_state),
        )
        .route("/services/{id}/owner-invite", get(owner_invite))
        .route("/operations/{id}", get(operation))
}

fn router(state: Shared) -> Router {
    Router::new()
        .route("/healthz", get(|| async { "ok" }))
        .route(
            "/v1/internal/application-deployments",
            post(accept_dispatch),
        )
        .merge(prepositioned::routes())
        .merge(boot_evidence::routes())
        .route(
            "/v1/authority/check",
            post(check_authority).layer(axum::extract::DefaultBodyLimit::max(1024)),
        )
        .route("/v1/agent/enroll", post(enroll))
        .route("/v1/agent/{id}/renew", post(renew_enrollment))
        .route("/v1/agent/{id}/identity", get(confirm_agent_identity))
        .route("/v1/agent/{id}/poll", post(poll))
        .route("/v1/agent/{id}/authorizations", get(pool_authorization))
        .route(
            "/v1/agent/{id}/boot-binding",
            post(boot_binding_for_agent).layer(axum::extract::DefaultBodyLimit::max(2048)),
        )
        .route(
            "/v1/agent/{id}/direct-deployment",
            post(direct_deployment_for_agent).layer(axum::extract::DefaultBodyLimit::max(2048)),
        )
        .route(
            "/v1/agent/{id}/package-delivery",
            post(package_delivery::grant).layer(axum::extract::DefaultBodyLimit::max(2048)),
        )
        .route(
            "/v1/agent/{id}/accelerator/{op}",
            post(accelerator_for_agent).layer(axum::extract::DefaultBodyLimit::max(4096)),
        )
        .route(
            "/v1/agent/{id}/services/{service_id}/redeem",
            post(redeem_service_invite),
        )
        .route("/packages/{name}", get(package_download))
        .layer(middleware::from_fn(security_headers))
        .with_state(state)
}

async fn security_headers(request: axum::extract::Request, next: Next) -> Response {
    let package = request.uri().path().starts_with("/packages/");
    let mut response = next.run(request).await;
    response
        .headers_mut()
        .insert(header::X_CONTENT_TYPE_OPTIONS, "nosniff".parse().unwrap());
    response.headers_mut().insert(
        header::CONTENT_SECURITY_POLICY,
        "default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
            .parse()
            .unwrap(),
    );
    if !package {
        response
            .headers_mut()
            .insert(header::CACHE_CONTROL, "no-store".parse().unwrap());
    }
    response
}

fn read_string(path: &Path) -> Result<String> {
    Ok(std::fs::read_to_string(path)
        .with_context(|| format!("read {}", path.display()))?
        .trim()
        .into())
}

async fn reconcile(state: Shared) {
    let mut interval = tokio::time::interval(Duration::from_secs(2));
    let mut retirement_backoff: HashMap<Uuid, (u32, tokio::time::Instant)> = HashMap::new();
    loop {
        interval.tick().await;
        let provisioning = {
            let state = state.clone();
            tokio::task::spawn_blocking(move || state.store.provisioning()).await
        };
        match provisioning {
            Ok(Ok(jobs)) => {
                for (service, operation) in jobs {
                    let bindings = {
                        let state = state.clone();
                        let op = operation.clone();
                        tokio::task::spawn_blocking(move || state.store.dependency_bindings(&op))
                            .await
                    };
                    let bindings = match bindings {
                        Ok(Ok(Some(bindings))) => bindings,
                        Ok(Ok(None)) => continue,
                        Ok(Err(error)) => {
                            tracing::warn!(%error, service_id = %service.id, "could not resolve Service dependencies");
                            continue;
                        }
                        Err(error) => {
                            tracing::warn!(%error, service_id = %service.id, "blocking dependency task failed");
                            continue;
                        }
                    };
                    let result = if let Err(error) = state.store.check_workload_config(&service) {
                        Err(error)
                    } else {
                        state
                            .loran
                            .provision(
                                &service,
                                operation.detail == "open",
                                &state.store,
                                &state.catalog,
                                bindings,
                                state
                                    .public_https
                                    .get(&service.package.service.sha256)
                                    .cloned()
                                    .unwrap_or_default(),
                            )
                            .await
                    };
                    let saved = {
                        let state = state.clone();
                        tokio::task::spawn_blocking(move || match result {
                            Ok((deployment, key)) => {
                                state.store.provisioned(operation, deployment, key)
                            }
                            Err(error) => state
                                .store
                                .provisioning_failed(operation, error.to_string()),
                        })
                        .await
                    };
                    match saved {
                        Ok(Ok(())) => {}
                        Ok(Err(error)) => {
                            tracing::warn!(%error, "could not record Realm provisioning result");
                        }
                        Err(error) => {
                            tracing::warn!(%error, "blocking provisioning task failed");
                        }
                    }
                }
            }
            Ok(Err(error)) => {
                tracing::warn!(%error, "could not load pending provisioning operations")
            }
            Err(error) => tracing::warn!(%error, "blocking provisioning load failed"),
        }
        let retirements = {
            let state = state.clone();
            tokio::task::spawn_blocking(move || state.store.pending_retirement()).await
        };
        match retirements {
            Ok(Ok(jobs)) => {
                let now = tokio::time::Instant::now();
                let active: std::collections::HashSet<Uuid> =
                    jobs.iter().map(|(_, op)| op.id).collect();
                retirement_backoff.retain(|id, _| active.contains(id));
                for (service, operation) in jobs {
                    if retirement_backoff
                        .get(&operation.id)
                        .is_some_and(|(_, next)| now < *next)
                    {
                        continue;
                    }
                    let Some(realm) = service.realm.as_deref() else {
                        continue;
                    };
                    let operation_id = operation.id;
                    let retired = async {
                        if service
                            .application
                            .as_ref()
                            .is_some_and(|app| app.agent_redeems_invite)
                        {
                            state.admission.revoke(realm, service.id).await?;
                            let store = state.clone();
                            let service = service.clone();
                            let retiring = operation.clone();
                            if !tokio::task::spawn_blocking(move || {
                                store.store.should_retire_realm(&service, &retiring)
                            })
                            .await??
                            {
                                return Ok(());
                            }
                        }
                        state.loran.retire(realm).await
                    }
                    .await;
                    let retired = match retired {
                        Ok(()) => {
                            let state = state.clone();
                            tokio::task::spawn_blocking(move || state.store.retired(operation))
                                .await
                                .map_err(anyhow::Error::from)
                                .and_then(|res| res)
                        }
                        Err(error) => Err(error),
                    };
                    match retired {
                        Ok(()) => {
                            retirement_backoff.remove(&operation_id);
                        }
                        Err(error) => {
                            let attempts = retirement_backoff
                                .get(&operation_id)
                                .map_or(0, |(count, _)| *count)
                                .saturating_add(1);
                            let delay_secs = (2u64 << attempts.min(5)).min(60);
                            retirement_backoff.insert(
                                operation_id,
                                (
                                    attempts,
                                    tokio::time::Instant::now() + Duration::from_secs(delay_secs),
                                ),
                            );
                            tracing::warn!(%error, service_id = %service.id, retry_in_secs = delay_secs, "Realm retirement is pending");
                        }
                    }
                }
            }
            Ok(Err(error)) => tracing::warn!(%error, "could not load pending retirements"),
            Err(error) => tracing::warn!(%error, "blocking retirement load failed"),
        }
    }
}

// ASP Admin uses App IDs for full Realm names. The store keeps its existing document format.
fn admin_service(mut service: Service) -> Result<Value> {
    let configured = service.workload_config.take().is_some();
    let mut view = serde_json::to_value(service)?;
    let fields = view
        .as_object_mut()
        .context("Service must serialize as a JSON object")?;
    let app_id = fields.remove("realm").unwrap_or(Value::Null);
    fields.insert("workload_configured".into(), Value::Bool(configured));
    fields.insert("app_id".into(), app_id);
    Ok(view)
}

async fn dashboard(State(state): State<Shared>) -> Api<Json<Value>> {
    let payload = store_blocking(move || {
        Ok(json!({
            "packages": state.catalog.packages,
            "pools": state.store.pools()?,
            "local_publisher": {
                "name": "Local actr publisher",
                "url": format!("https://{}/", state.domain),
            },
            "publishers": state.store.publishers()?,
            "services": state.store.services()?.into_iter().map(admin_service).collect::<Result<Vec<_>>>()?,
            "operations": state.store.operations()?,
        }))
    })
    .await?;
    Ok(Json(payload))
}

impl Server {
    pub fn inventory(&self) -> Result<ManagedInventory> {
        let state = &self.state;
        let pools = state.store.pools()?;
        let mut latest = HashMap::new();
        for op in state.store.operations()? {
            latest.entry(op.service_id).or_insert(op.detail);
        }
        let records = state.store.services()?;
        let mut allocated = HashMap::<Uuid, crate::protocol::Resources>::new();
        for service in &records {
            if let Some(pool) = service.pool_id.filter(|_| service.state != "deleted") {
                allocated
                    .entry(pool)
                    .or_default()
                    .reserve(service.resources());
            }
        }
        let prepared_services = records
            .iter()
            .filter(|service| service.state == "available" && service.realm.is_none())
            .map(prepared_service)
            .collect();
        let services = records
            .into_iter()
            .filter_map(|service| {
                if service.state == "deleted" {
                    return None;
                }
                let (health, health_reason, health_observed_at) = service.workload_health(now());
                Some(ManagedService {
                    agent_redeems_invite: service.agent_redeems_invite(),
                    pool_id: service.pool_id,
                    resources: service.resources(),
                    id: service.id,
                    name: service.name,
                    state: service.state,
                    app_id: service.realm?,
                    actr_id: service.actr_id,
                    pool_online: pools
                        .iter()
                        .any(|pool| Some(pool.id) == service.pool_id && pool.online),
                    health,
                    health_reason,
                    health_observed_at,
                    service_type: service.package.service.actor_type,
                    service_digest: service.package.service.sha256,
                    application_managed: service.application.is_some(),
                    dependency_service_ids: service
                        .application
                        .as_ref()
                        .map(|app| app.dependencies.values().copied().collect())
                        .unwrap_or_default(),
                    profile_sequence: service
                        .deployment
                        .map(|deployment| deployment.profile_sequence),
                    detail: service
                        .dependency_detail
                        .or_else(|| latest.remove(&service.id)),
                })
            })
            .collect();
        let pools = pools
            .into_iter()
            .map(|pool| ManagedPool {
                id: pool.id,
                name: pool.name,
                online: pool.online,
                enabled: pool.enabled,
                fresh_asp: pool.fresh_asp,
                assigned_service_id: pool.assigned_service_id,
                ready_for_tasks: pool.ready_for_tasks,
                budget: crate::protocol::Resources::from_capacity(&pool.capacity),
                allocated: allocated.get(&pool.id).copied().unwrap_or_default(),
                available: crate::protocol::Resources::from_capacity(&pool.capacity)
                    .remaining(allocated.get(&pool.id).copied().unwrap_or_default()),
                backend: pool.capacity.backend,
                storage_class: pool.capacity.storage_class.clone(),
                profiles: pool.capacity.profiles,
            })
            .collect();
        Ok(ManagedInventory {
            pool_packages: state.store.pool_packages()?,
            provider: state.domain.clone(),
            pools,
            services,
            prepared_services,
            pending_applications: Vec::new(),
        })
    }

    // Explicit preparation and inline reservation share the same verification path.
    async fn resolve_service_package(
        &self,
        service_digest: &str,
        publisher_id: Option<Uuid>,
    ) -> Api<crate::protocol::Package> {
        let state = &self.state;
        Ok(if let Some(id) = publisher_id {
            let publisher = store_blocking({
                let state = state.clone();
                move || state.store.publisher(id)
            })
            .await?;
            state
                .publishers
                .prepare(&publisher, service_digest, None, &state.catalog)
                .await?
        } else {
            state
                .loran
                .prepare_package(service_digest, None, &state.catalog)
                .await?
        })
    }

    pub async fn external_service_profile(&self, digest: &str, publisher_id: Uuid) -> Api<Value> {
        let publisher = store_blocking({
            let state = self.state.clone();
            move || state.store.publisher(publisher_id)
        })
        .await?;
        Ok(self.state.publishers.preview(&publisher, digest).await?)
    }

    // Prepare verifies the package independently of the UI's signed form projection.
    fn validate_configuration(
        state: &App,
        package: &crate::protocol::Package,
        values: crate::protocol::WorkloadConfig,
    ) -> Api<crate::workload_config::PreparedConfig> {
        let file = std::fs::File::open(state.catalog.path(&package.service.sha256)?)
            .map_err(anyhow::Error::from)?;
        asp_protocol::artifact::network_grants(&file, &values, &package.service.sha256)
            .map_err(|error| ApiError(StatusCode::UNPROCESSABLE_ENTITY, error.to_string()))?;
        // Keep instance values sealed. Resolve grants again only when delivering a start.
        Ok(crate::workload_config::PreparedConfig {
            values,
            ..Default::default()
        })
    }

    pub async fn prepare_published(&self, input: PreparePublished) -> Api<PreparedService> {
        let state = self.state.clone();
        check_name(&input.name)?;
        let key = format!("loran-prepare:{}", input.request_id);
        let fingerprint = if input.workload_config.is_empty() {
            serde_json::to_string(&input).map_err(anyhow::Error::from)?
        } else {
            state.store.workload_key()?.fingerprint(&input)?
        };
        let existing = {
            let state = state.clone();
            let key = key.clone();
            let fingerprint = fingerprint.clone();
            store_blocking(move || state.store.prepared(&key, &fingerprint)).await?
        };
        let service = match existing {
            Some(service) => service,
            None => {
                let package = self
                    .resolve_service_package(&input.service_digest, input.publisher_id)
                    .await?;
                let name = input.name;
                let pool = input.pool_id;
                let resources = input.resources;
                let configuration =
                    Self::validate_configuration(&state, &package, input.workload_config)?;
                store_blocking(move || {
                    state.store.prepare_configured(
                        package,
                        name,
                        pool,
                        resources,
                        (&key, &fingerprint),
                        configuration,
                    )
                })
                .await?
            }
        };
        Ok(prepared_service(&service))
    }

    pub fn supports_inline_services(&self) -> bool {
        self.state.store.workload_key().is_ok()
    }

    pub fn inline_fingerprint(&self, input: &InlineApplication) -> Api<String> {
        Ok(self.state.store.workload_key()?.fingerprint(input)?)
    }

    pub async fn inline_bindings(
        &self,
        operation: Uuid,
        fingerprint: String,
    ) -> Api<Option<InlineBindings>> {
        let state = self.state.clone();
        store_blocking(move || state.store.inline_bindings(operation, &fingerprint)).await
    }

    /// Verify archives before taking the placement write lock. Resource and
    /// configuration changes become visible together, already held by this App.
    pub async fn reserve_inline(
        &self,
        operation: Uuid,
        fingerprint: String,
        selection: &actr_protocol::app_profile::AppPackageSelection,
        specs: BTreeMap<String, crate::protocol::InlineService>,
    ) -> Api<InlineBindings> {
        let state = &self.state;
        let invalid = |message: &str| ApiError(StatusCode::UNPROCESSABLE_ENTITY, message.into());
        selection.check().map_err(|message| invalid(&message))?;
        // Check the entire graph before downloading archives or debiting a pool.
        service_order(selection, &specs).map_err(|cause| invalid(&cause.to_string()))?;
        let mut types = HashSet::new();
        let mut services = BTreeMap::new();
        for (alias, spec) in specs {
            let reference = selection
                .packages
                .get(&alias)
                .ok_or_else(|| invalid("Unknown Service reference"))?;
            if reference.fixed_digest() != Some(&spec.service_digest)
                || !types.insert(reference.r#type.clone())
            {
                return Err(invalid("Invalid Service binding in the selected template"));
            }
            let registered = if reference.href.contains(asp_protocol::prepositioned::PREFIX) {
                if spec.publisher_id.is_some() {
                    return Err(invalid("local package cannot use external publisher"));
                }
                let app = state.clone();
                let href = reference.href.clone();
                let digest = spec.service_digest.clone();
                store_blocking(move || app.store.registered(spec.pool_id, &href, &digest)).await?
            } else {
                None
            };
            let package = if let Some(r) = &registered {
                if spec.resources.storage_bytes < r.item.size {
                    return Err(invalid("Storage budget is smaller than the local archive"));
                }
                r.package()
            } else {
                self.resolve_service_package(&spec.service_digest, spec.publisher_id)
                    .await?
            };
            if package.service.sha256 != spec.service_digest
                || package.service.actor_type != reference.r#type
                || !supports_dependencies(&package.profile, !reference.dependencies.is_empty())
            {
                return Err(invalid(
                    "Service type or dependencies do not match the selected package",
                ));
            }
            let app = state.clone();
            let service = tokio::task::spawn_blocking(move || {
                let configuration = if let Some(r) = registered {
                    r.grants(&spec.workload_config)?;
                    crate::workload_config::PreparedConfig {
                        values: spec.workload_config,
                        ..Default::default()
                    }
                } else {
                    Self::validate_configuration(&app, &package, spec.workload_config)?
                };
                Ok::<_, ApiError>(crate::store::NewService {
                    package,
                    pool: spec.pool_id,
                    resources: spec.resources,
                    configuration,
                })
            })
            .await
            .map_err(anyhow::Error::from)??;
            services.insert(alias, service);
        }
        let primary = selection.primary_package.clone();
        let state = state.clone();
        store_blocking(move || {
            state
                .store
                .reserve_inline(operation, &fingerprint, &primary, services)
        })
        .await
    }

    pub fn release_inline(&self, operation: Uuid, fingerprint: &str) -> Result<()> {
        self.state.store.release_inline(operation, fingerprint)
    }

    pub async fn dispatch_application(
        &self,
        input: &DispatchApplication,
    ) -> Api<DeploymentReceipt> {
        let response = self
            .dispatch_client
            .post(self.dispatch_url.clone())
            .bearer_auth(&self.state.dispatch_token)
            .json(input)
            .send()
            .await
            .map_err(|cause| {
                tracing::warn!(%cause, "could not dispatch Application to ASP over HTTPS");
                ApiError(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "Could not dispatch the created Application to ASP.".into(),
                )
            })?;
        let status = response.status();
        if status != StatusCode::ACCEPTED {
            let body = response.json::<Value>().await.unwrap_or_default();
            return Err(ApiError(
                status,
                body["error"]
                    .as_str()
                    .unwrap_or("ASP rejected the deployment.")
                    .into(),
            ));
        }
        response.json().await.map_err(|_| {
            ApiError(
                StatusCode::SERVICE_UNAVAILABLE,
                "ASP returned an invalid deployment receipt.".into(),
            )
        })
    }

    pub fn reserve_application(
        &self,
        input: &crate::protocol::CreatePublishedApplication,
        selection: &actr_protocol::app_profile::AppPackageSelection,
    ) -> Result<()> {
        self.hold_application(input, selection, crate::store::ApplicationHold::Reservation)
    }

    pub fn bind_application(
        &self,
        input: &crate::protocol::CreatePublishedApplication,
        selection: &actr_protocol::app_profile::AppPackageSelection,
    ) -> Result<()> {
        self.hold_application(input, selection, crate::store::ApplicationHold::Binding)
    }

    fn hold_application(
        &self,
        input: &crate::protocol::CreatePublishedApplication,
        selection: &actr_protocol::app_profile::AppPackageSelection,
        hold: crate::store::ApplicationHold,
    ) -> Result<()> {
        let services = application_services(
            &self.state.store,
            selection,
            input.service_id,
            &input.dependency_services,
            input.open,
            self.state.asp_audience.as_deref().unwrap_or_default(),
        )?;
        self.state
            .store
            .reserve_application(input.request_id, &services, hold)
    }

    pub fn application_placements(
        &self,
        operation: Uuid,
        primary: Uuid,
        dependencies: &BTreeMap<String, Uuid>,
    ) -> Result<BTreeMap<Uuid, Uuid>> {
        let services = std::iter::once(primary)
            .chain(dependencies.values().copied())
            .collect::<Vec<_>>();
        self.state
            .store
            .application_placements(operation, &services)
    }

    pub fn cancel_application(&self, operation: Uuid) -> Result<()> {
        self.state.store.cancel_application(operation)
    }

    pub fn cancel_service_deployment(
        &self,
        service: Uuid,
        request_id: Uuid,
    ) -> Api<DeploymentReceipt> {
        let operation = self
            .state
            .store
            .cancel_service_deployment(service, request_id)?;
        Ok(DeploymentReceipt {
            id: operation.id,
            service_id: service,
        })
    }

    pub fn retry_managed_service(&self, service: Uuid, request_id: Uuid) -> Api<DeploymentReceipt> {
        let current = self.state.store.service(service)?;
        if current.application.is_none() {
            return Err(ApiError(
                StatusCode::CONFLICT,
                "Service is not managed by an Application".into(),
            ));
        }
        let operation = self.state.store.action_with_audience(
            service,
            Action::Start,
            &format!("retry-managed-service:{request_id}"),
            self.state.asp_audience.as_deref(),
        )?;
        Ok(DeploymentReceipt {
            id: operation.id,
            service_id: service,
        })
    }

    pub fn restart_managed_service(
        &self,
        service: Uuid,
        request_id: Uuid,
    ) -> Api<DeploymentReceipt> {
        let operation = self
            .state
            .store
            .restart_unhealthy_service(service, request_id)?;
        Ok(DeploymentReceipt {
            id: operation.id,
            service_id: service,
        })
    }

    pub async fn deploy_published(&self, release: StartPublished) -> Api<DeploymentReceipt> {
        let state = self.state.clone();
        check_name(&release.name)?;
        let key = format!("loran-deployment:{}", release.request_id);
        let fingerprint = serde_json::to_string(&release).map_err(anyhow::Error::from)?;
        let existing = {
            let state = state.clone();
            let key = key.clone();
            let fingerprint = fingerprint.clone();
            store_blocking(move || state.store.published_deployment(&key, &fingerprint)).await?
        };
        let operation = match existing {
            Some(operation) => operation,
            None => {
                let package = state
                    .loran
                    .prepare_published(&release, &state.catalog)
                    .await?;
                // This endpoint does not accept workload configuration. Validate
                // the empty input before reserving a Service or provisioning a Realm.
                Self::validate_configuration(&state, &package, Default::default())?;
                store_blocking(move || {
                    state.store.deploy_published(
                        package,
                        &release,
                        &key,
                        &fingerprint,
                        &state.domain,
                    )
                })
                .await?
            }
        };
        Ok(DeploymentReceipt {
            id: operation.id,
            service_id: operation.service_id,
        })
    }

    pub fn owner_invitation(&self, id: Uuid) -> Result<String> {
        owner_invitation(&self.state, id)
    }
}

async fn accept_dispatch(
    State(state): State<Shared>,
    Extension(peer): Extension<PeerCertificate>,
    headers: HeaderMap,
    Json(input): Json<DispatchApplication>,
) -> Api<(StatusCode, Json<DeploymentReceipt>)> {
    let valid_token = headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
        .is_some_and(|value| bool::from(value.as_bytes().ct_eq(state.dispatch_token.as_bytes())));
    let valid_peer = peer.0.as_deref().is_some_and(|fp| {
        bool::from(
            fp.as_bytes()
                .ct_eq(state.dispatch_cert_fingerprint.as_bytes()),
        )
    });
    if !valid_token || !valid_peer {
        return Err(ApiError(
            StatusCode::UNAUTHORIZED,
            "Invalid ASP dispatch credential.".into(),
        ));
    }
    let fingerprint = serde_json::to_string(&input).map_err(anyhow::Error::from)?;
    let key = format!("application:{}", input.operation_id);
    let existing = {
        let state = state.clone();
        let key = key.clone();
        let fingerprint = fingerprint.clone();
        store_blocking(move || state.store.published_deployment(&key, &fingerprint)).await?
    };
    let operation = if let Some(operation) = existing {
        operation
    } else {
        let value: Value =
            serde_json::from_str(&input.realm_profile).map_err(anyhow::Error::from)?;
        let realm = value["app"]["name"]
            .as_str()
            .context("missing realm name in dispatched Profile")?
            .to_owned();
        let profile = state.loran.verify_profile(&input.realm_profile, &realm)?;
        let selection = profile
            .selection
            .clone()
            .context("signed Profile has no package selection")?;
        if profile.app.status != actr_protocol::app_profile::AppStatus::Active {
            return Err(ApiError(StatusCode::CONFLICT, "App is not active".into()));
        }
        let open = profile.policy.membership == actr_protocol::app_profile::MembershipMode::Open;
        tokio::task::spawn_blocking(move || {
            let services = application_services(
                &state.store,
                &selection,
                input.service_id,
                &input.dependency_services,
                open,
                state.asp_audience.as_deref().unwrap_or_default(),
            )?;
            state
                .store
                .launch_application(&input, services, &fingerprint, &realm, open)
        })
        .await
        .map_err(anyhow::Error::from)?
        .map_err(|error| {
            if let Some(error) = error.downcast_ref::<crate::store::PlacementUnavailable>() {
                ApiError(StatusCode::SERVICE_UNAVAILABLE, error.to_string())
            } else {
                error.into()
            }
        })?
    };
    Ok((
        StatusCode::ACCEPTED,
        Json(DeploymentReceipt {
            id: operation.id,
            service_id: operation.service_id,
        }),
    ))
}

// Both runtimes enforce the signed dependency lock and privacy contract
// against the deployment's managed egress bindings.
fn supports_dependencies(profile: &str, has_dependencies: bool) -> bool {
    !has_dependencies || matches!(profile, "actr.component/1" | "actr.container/1")
}

/// Both inline and prepared deployments must resolve the same Service DAG.
fn service_order<'a, T>(
    selection: &actr_protocol::app_profile::AppPackageSelection,
    services: &'a BTreeMap<String, T>,
) -> Result<Vec<&'a str>> {
    ensure!(
        selection.packages.contains_key(&selection.front_package)
            && services.contains_key(&selection.primary_package)
            && !services.contains_key(&selection.front_package)
            && services.len() + 1 == selection.packages.len(),
        "select one Service for each Service package in the template"
    );
    for (name, package) in &selection.packages {
        ensure!(
            name == &selection.front_package || services.contains_key(name),
            "unknown Service reference"
        );
        ensure!(
            package
                .dependencies
                .values()
                .all(|target| services.contains_key(target)),
            "managed Services must depend on other managed Services"
        );
    }
    let mut resolved = HashSet::new();
    let mut order = Vec::with_capacity(services.len());
    while order.len() < services.len() {
        let prior = order.len();
        for name in services.keys() {
            if !resolved.contains(name)
                && selection.packages[name]
                    .dependencies
                    .values()
                    .all(|target| resolved.contains(target))
            {
                resolved.insert(name);
                order.push(name.as_str());
            }
        }
        ensure!(
            order.len() > prior,
            "managed Service dependencies contain a cycle"
        );
    }
    Ok(order)
}

fn application_services(
    store: &Store,
    selection: &actr_protocol::app_profile::AppPackageSelection,
    primary: Uuid,
    dependencies: &BTreeMap<String, Uuid>,
    _open: bool,
    audience: &str,
) -> Result<Vec<ApplicationService>> {
    // Invite-only clients are independently scoped by signed package reference.
    // Admission mode does not change the deployment graph or placement checks.
    let mut ids = dependencies.clone();
    ensure!(
        ids.insert(selection.primary_package.clone(), primary)
            .is_none(),
        "primary Service cannot also be a dependency binding"
    );
    let mut types = HashSet::new();
    let mut used_ids = HashSet::new();
    let mut services = Vec::with_capacity(ids.len());
    for name in service_order(selection, &ids)? {
        let id = ids[name];
        let package = &selection.packages[name];
        let prepared = store.service(id)?;
        ensure!(
            used_ids.insert(id) && types.insert(package.r#type.clone()),
            "managed Services require distinct prepared instances and Actr types"
        );
        ensure!(
            package.fixed_digest() == Some(prepared.package.service.sha256.as_str())
                && package.r#type == prepared.package.service.actor_type,
            "prepared Service does not match the application template"
        );
        ensure!(
            supports_dependencies(&prepared.package.profile, !package.dependencies.is_empty()),
            "managed dependency egress requires a WASM or OCI Service"
        );
        if package.href.contains(asp_protocol::prepositioned::PREFIX) {
            let r = store
                .registered(
                    prepared.pool_id.context("missing local pool")?,
                    &package.href,
                    &package.sha256,
                )?
                .context("missing local package")?;
            ensure!(
                serde_json::to_value(r.package())? == serde_json::to_value(&prepared.package)?,
                "wrong registered package"
            );
        }
        if let Some(release) = store.local_application(&prepared, audience, selection)? {
            ensure!(
                release.package_ref == name,
                "unapproved local Service binding"
            );
        }
        services.push(ApplicationService {
            id,
            artifact: prepared.package.service,
            dependencies: package
                .dependencies
                .iter()
                .map(|(alias, reference)| (alias.clone(), ids[reference]))
                .collect(),
        });
    }
    Ok(services)
}

fn prepared_service(service: &Service) -> PreparedService {
    PreparedService {
        id: service.id,
        name: service.name.clone(),
        profile: service.package.profile.clone(),
        service_type: service.package.service.actor_type.clone(),
        service_digest: service.package.service.sha256.clone(),
        resources: service.prepared_resources(),
        pool_id: service.pool_id,
    }
}

async fn publishers(State(state): State<Shared>) -> Api<Json<Vec<PublisherSummary>>> {
    Ok(Json(
        store_blocking(move || state.store.publishers()).await?,
    ))
}

async fn remove_publisher(
    State(state): State<Shared>,
    RoutePath(id): RoutePath<Uuid>,
) -> Api<StatusCode> {
    if store_blocking(move || state.store.remove_publisher(id)).await? {
        Ok(StatusCode::NO_CONTENT)
    } else {
        Err(ApiError(
            StatusCode::NOT_FOUND,
            "unknown actr publisher".into(),
        ))
    }
}

fn is_local_publisher_origin(url: &Url, local_domain: &str) -> bool {
    url.host_str().is_some_and(|host| {
        host.trim_end_matches('.')
            .eq_ignore_ascii_case(local_domain.trim_end_matches('.'))
    })
}

async fn register_publisher(
    State(state): State<Shared>,
    Json(input): Json<RegisterPublisher>,
) -> Api<(StatusCode, Json<PublisherSummary>)> {
    let mut publisher = input.validate()?;
    if is_local_publisher_origin(&publisher.summary.url, &state.domain) {
        return Err(ApiError(
            StatusCode::CONFLICT,
            format!(
                "https://{} is already available as the Local actr publisher",
                state.domain
            ),
        ));
    }
    let existing = {
        let state = state.clone();
        store_blocking(move || state.store.publishers()).await?
    };
    if existing
        .iter()
        .any(|item| item.url == publisher.summary.url || item.name == publisher.summary.name)
    {
        return Err(ApiError(
            StatusCode::CONFLICT,
            "could not add Publisher; its name or URL may already be registered".into(),
        ));
    }
    state.publishers.connect(&mut publisher).await?;
    let summary = publisher.summary.clone();
    store_blocking(move || state.store.add_publisher(&publisher)).await?;
    Ok((StatusCode::CREATED, Json(summary)))
}

async fn publisher_packages(
    State(state): State<Shared>,
    RoutePath(id): RoutePath<Uuid>,
) -> Api<Json<Vec<Release>>> {
    let publisher = {
        let state = state.clone();
        store_blocking(move || state.store.publisher(id)).await?
    };
    Ok(Json(state.publishers.releases(&publisher).await?))
}

#[derive(Deserialize)]
struct Named {
    name: String,
}

fn check_name(name: &str) -> Result<()> {
    ensure!(
        !name.trim().is_empty() && name.len() <= 128 && !name.chars().any(char::is_control),
        "name is required and must be at most 128 bytes"
    );
    Ok(())
}

async fn invite(State(state): State<Shared>, Json(input): Json<Named>) -> Api<Json<Value>> {
    check_name(&input.name)?;
    let token = format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());
    let token_hash = digest(token.as_bytes());
    store_blocking(move || state.store.invite(&input.name, &token_hash)).await?;
    Ok(Json(json!({"invitation":token,"expires_in":600})))
}

async fn invite_pool_recovery(
    State(state): State<Shared>,
    RoutePath(id): RoutePath<Uuid>,
) -> Api<Json<Value>> {
    let token = format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());
    let token_hash = digest(token.as_bytes());
    store_blocking(move || state.store.invite_pool_recovery(id, &token_hash)).await?;
    Ok(Json(json!({"invitation":token,"expires_in":600})))
}

#[derive(Deserialize)]
struct Enable {
    enabled: bool,
}

async fn enable(
    State(state): State<Shared>,
    RoutePath(id): RoutePath<Uuid>,
    Json(input): Json<Enable>,
) -> Api<Json<Vec<Pool>>> {
    let pools = store_blocking(move || {
        state.store.enable_pool(id, input.enabled)?;
        state.store.pools()
    })
    .await?;
    Ok(Json(pools))
}

async fn publish_pool_authorization(
    State(state): State<Shared>,
    RoutePath(id): RoutePath<Uuid>,
    body: axum::body::Bytes,
) -> Api<StatusCode> {
    use asp_protocol::authorization::{MAX_DELIVERY_BYTES, PoolAuthorization};
    let invalid = || {
        ApiError(
            StatusCode::BAD_REQUEST,
            "Invalid authorization delivery".into(),
        )
    };
    if body.len() > MAX_DELIVERY_BYTES {
        return Err(invalid());
    }
    let authorization: PoolAuthorization = serde_json::from_slice(&body).map_err(|_| invalid())?;
    if !authorization.valid_transport() {
        return Err(invalid());
    }
    if !store_blocking(move || state.store.publish_pool_authorization(id, &authorization)).await? {
        return Err(ApiError(
            StatusCode::CONFLICT,
            "Unknown pool or conflicting authorization sequence".into(),
        ));
    }
    Ok(StatusCode::NO_CONTENT)
}

// The client authenticates the status authority over HTTPS and checks this
// response against its fresh nonce. The route does not disclose any grants.
async fn check_authority(
    State(state): State<Shared>,
    Json(check): Json<crate::store::authority::GrantCheck>,
) -> Api<Response> {
    let denied = || ApiError(StatusCode::FORBIDDEN, "No current authorization".into());
    if check.nonce.len() != 64 || !check.nonce.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(denied());
    }
    let nonce = check.nonce.clone();
    tokio::task::spawn_blocking(move || state.store.check_grants(&check))
        .await
        .map_err(|_| denied())?
        .map_err(|_| denied())?;
    Ok(([(axum::http::header::CACHE_CONTROL, "no-store")], nonce).into_response())
}

async fn pool_authorization(
    State(state): State<Shared>,
    RoutePath(id): RoutePath<Uuid>,
    Extension(peer): Extension<PeerCertificate>,
) -> Api<Response> {
    let certificate = peer.0.ok_or_else(|| {
        ApiError(
            StatusCode::UNAUTHORIZED,
            "Agent client certificate required".into(),
        )
    })?;
    let delivery =
        tokio::task::spawn_blocking(move || state.store.pool_authorization(id, &certificate))
            .await
            .map_err(anyhow::Error::from)?
            .map_err(agent_access_error)?;
    Ok((
        [(axum::http::header::CACHE_CONTROL, "no-store")],
        Json(delivery),
    )
        .into_response())
}

async fn boot_observation(
    State(state): State<Shared>,
    RoutePath(pool): RoutePath<Uuid>,
) -> Api<Json<Option<crate::store::FreshBootObservation>>> {
    Ok(Json(
        store_blocking(move || state.store.fresh_boot_observation(pool)).await?,
    ))
}

async fn direct_deployment_for_agent(
    State(state): State<Shared>,
    RoutePath(pool): RoutePath<Uuid>,
    Extension(peer): Extension<PeerCertificate>,
    spki: Option<Extension<PeerSpkiSha256>>,
    Json(query): Json<asp_protocol::authorization::DirectDeploymentQuery>,
) -> Api<Json<asp_protocol::authorization::DirectDeploymentResponse>> {
    let denied = || {
        ApiError(
            StatusCode::FORBIDDEN,
            "No current deployment approval".into(),
        )
    };
    let (Some(fingerprint), Some(Extension(spki))) = (peer.0, spki) else {
        return Err(denied());
    };
    let approval = tokio::task::spawn_blocking(move || {
        state
            .store
            .direct_test_deployment_for_agent(pool, &fingerprint, spki.0, query)
    })
    .await
    .map_err(|_| denied())?
    .map_err(|_| denied())?;
    Ok(Json(approval))
}

async fn accelerator_for_agent(
    State(state): State<Shared>,
    RoutePath((pool, op)): RoutePath<(Uuid, String)>,
    Extension(peer): Extension<PeerCertificate>,
    spki: Option<Extension<PeerSpkiSha256>>,
    Json(request): Json<asp_protocol::accelerator::AgentSlotRequest>,
) -> Api<Json<asp_protocol::accelerator::AgentSlotResponse>> {
    let denied = || {
        ApiError(
            StatusCode::FORBIDDEN,
            "Accelerator transition refused".into(),
        )
    };
    let (Some(fingerprint), Some(Extension(spki))) = (peer.0, spki) else {
        return Err(denied());
    };
    let response = tokio::task::spawn_blocking(move || {
        state
            .store
            .accelerator_for_agent(pool, &fingerprint, spki.0, &op, request)
    })
    .await
    .map_err(|_| denied())?
    .map_err(|_| denied())?;
    Ok(Json(response))
}

async fn boot_binding_for_agent(
    State(state): State<Shared>,
    RoutePath(pool): RoutePath<Uuid>,
    Extension(peer): Extension<PeerCertificate>,
    spki: Option<Extension<PeerSpkiSha256>>,
    Json(query): Json<asp_protocol::authorization::FreshBootQuery>,
) -> Api<Json<asp_protocol::authorization::FreshBootResponse>> {
    let denied = || ApiError(StatusCode::FORBIDDEN, "No current boot approval".into());
    let (Some(fingerprint), Some(Extension(spki))) = (peer.0, spki) else {
        return Err(denied());
    };
    let approval = tokio::task::spawn_blocking(move || {
        state
            .store
            .boot_binding_for_agent(pool, &fingerprint, spki.0, query)
    })
    .await
    .map_err(|_| denied())?
    .map_err(|_| denied())?;
    Ok(Json(approval))
}

#[derive(Deserialize)]
struct Prepare {
    name: String,
    package: String,
    request_id: Uuid,
    publisher_id: Option<Uuid>,
    front: Option<String>,
    pool_id: Uuid,
    resources: crate::protocol::Resources,
    #[serde(default)]
    workload_config: crate::protocol::WorkloadConfig,
}

async fn prepare(State(state): State<Shared>, Json(input): Json<Prepare>) -> Api<Json<Value>> {
    check_name(&input.name)?;
    let key = input.request_id.to_string();
    let fields = (
        "prepare",
        &input.name,
        &input.package,
        input.publisher_id,
        &input.front,
        input.pool_id,
        input.resources,
    );
    let fingerprint = if input.workload_config.is_empty() {
        serde_json::to_string(&fields).map_err(anyhow::Error::from)?
    } else {
        state
            .store
            .workload_key()?
            .fingerprint(&(fields, &input.workload_config))?
    };
    let existing = {
        let state = state.clone();
        let key = key.clone();
        let fingerprint = fingerprint.clone();
        store_blocking(move || state.store.prepared(&key, &fingerprint)).await?
    };
    if let Some(service) = existing {
        return Ok(Json(admin_service(service)?));
    }
    let package = if let Some(id) = input.publisher_id {
        let publisher = {
            let state = state.clone();
            store_blocking(move || state.store.publisher(id)).await?
        };
        state
            .publishers
            .prepare(
                &publisher,
                &input.package,
                input.front.as_deref(),
                &state.catalog,
            )
            .await?
    } else {
        if input.front.is_some() {
            return Err(ApiError(
                StatusCode::BAD_REQUEST,
                "built-in packages already declare their Front".into(),
            ));
        }
        let package = state
            .catalog
            .packages
            .get(&input.package)
            .context("unknown built-in package")?
            .clone();
        // Named, staged Services must also have a published release-key profile.
        let signed = state
            .loran
            .service_profile(&package.service, &package.profile)
            .await?;
        let verification = package.clone();
        let catalog = state.clone();
        tokio::task::spawn_blocking(move || catalog.catalog.verify(&verification))
            .await
            .map_err(anyhow::Error::from)??;
        signed
            .check_archive(
                state.catalog.path(&package.service.sha256)?,
                package.service.sha256.clone(),
            )
            .await?;
        package
    };
    let name = input.name;
    let pool = input.pool_id;
    let resources = input.resources;
    let configuration = Server::validate_configuration(&state, &package, input.workload_config)?;
    let service = store_blocking(move || {
        state.store.prepare_configured(
            package,
            name,
            pool,
            resources,
            (&key, &fingerprint),
            configuration,
        )
    })
    .await?;
    Ok(Json(admin_service(service)?))
}

#[derive(Deserialize)]
struct PreparedPlacement {
    pool_id: Uuid,
    resources: crate::protocol::Resources,
}

async fn place_prepared(
    State(state): State<Shared>,
    RoutePath(id): RoutePath<Uuid>,
    Json(input): Json<PreparedPlacement>,
) -> Api<Json<Value>> {
    let service = store_blocking(move || {
        state
            .store
            .place_prepared(id, input.pool_id, input.resources)
    })
    .await?;
    Ok(Json(admin_service(service)?))
}

async fn delete_prepared(
    State(state): State<Shared>,
    RoutePath(id): RoutePath<Uuid>,
) -> Api<StatusCode> {
    store_blocking(move || state.store.delete_prepared(id)).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
struct AttachFront {
    sha256: String,
}

async fn attach_front(
    State(state): State<Shared>,
    RoutePath(id): RoutePath<Uuid>,
    Json(input): Json<AttachFront>,
) -> Api<Json<Value>> {
    let service = {
        let state = state.clone();
        store_blocking(move || state.store.service(id)).await?
    };
    if service.state != "available" {
        return Err(ApiError(
            StatusCode::CONFLICT,
            "select a Front before reserving this Service".into(),
        ));
    }
    let publisher = service
        .package
        .publisher_id
        .context("this Service uses a built-in Front")?;
    let stored = {
        let state = state.clone();
        store_blocking(move || state.store.publisher(publisher)).await?
    };
    let digest = service.package.service.sha256;
    let package = state
        .publishers
        .prepare(&stored, &digest, Some(&input.sha256), &state.catalog)
        .await?;
    let front = package.front.context("matching Front was not prepared")?;
    let updated =
        store_blocking(move || state.store.attach_front(id, publisher, &digest, front)).await?;
    Ok(Json(admin_service(updated)?))
}

#[derive(Deserialize)]
struct Reserve {
    pool_id: Uuid,
}

async fn reserve(
    State(state): State<Shared>,
    RoutePath(id): RoutePath<Uuid>,
    Json(input): Json<Reserve>,
) -> Api<Json<Value>> {
    let service = store_blocking(move || state.store.reserve(id, input.pool_id)).await?;
    Ok(Json(admin_service(service)?))
}

#[derive(Deserialize)]
struct Lease {
    lease_id: Uuid,
    renew: bool,
}

async fn edit_lease(
    State(state): State<Shared>,
    RoutePath(id): RoutePath<Uuid>,
    Json(input): Json<Lease>,
) -> Api<Json<Value>> {
    let service =
        store_blocking(move || state.store.alter_lease(id, input.lease_id, input.renew)).await?;
    Ok(Json(admin_service(service)?))
}

#[derive(Deserialize)]
struct Initialize {
    lease_id: Uuid,
    request_id: Uuid,
    open: bool,
}

async fn initialize(
    State(state): State<Shared>,
    RoutePath(id): RoutePath<Uuid>,
    Json(input): Json<Initialize>,
) -> Api<(StatusCode, Json<Operation>)> {
    let operation = store_blocking(move || {
        state.store.initialize(
            id,
            input.lease_id,
            &input.request_id.to_string(),
            &state.domain,
            input.open,
        )
    })
    .await?;
    Ok((StatusCode::ACCEPTED, Json(operation)))
}

async fn owner_invite(
    State(state): State<Shared>,
    RoutePath(id): RoutePath<Uuid>,
) -> Api<Json<Value>> {
    let invite = store_blocking(move || owner_invitation(&state, id)).await?;
    Ok(Json(json!({"invite": invite})))
}

fn owner_invitation(state: &App, id: Uuid) -> Result<String> {
    state
        .store
        .owner_invite(id)?
        .context("no initial Owner invitation is available")
}

#[derive(Deserialize)]
struct Change {
    action: Action,
    request_id: Uuid,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum DesiredState {
    Running,
    Stopped,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DesiredChange {
    state: DesiredState,
    request_id: Uuid,
}

async fn desired_state(
    State(state): State<Shared>,
    RoutePath(id): RoutePath<Uuid>,
    Json(input): Json<DesiredChange>,
) -> Api<(StatusCode, Json<crate::store::FixedState>)> {
    let action = match input.state {
        DesiredState::Running => Action::Start,
        DesiredState::Stopped => Action::Stop,
    };
    let operation = store_blocking(move || {
        let audience = state
            .asp_audience
            .as_deref()
            .context("missing ASP audience")?;
        state
            .store
            .set_fixed_service_state(id, action, input.request_id, audience)
    })
    .await?;
    Ok((StatusCode::ACCEPTED, Json(operation)))
}

async fn action(
    State(state): State<Shared>,
    RoutePath(id): RoutePath<Uuid>,
    Json(input): Json<Change>,
) -> Api<(StatusCode, Json<Operation>)> {
    let operation = store_blocking(move || {
        state.store.action_with_audience(
            id,
            input.action,
            &input.request_id.to_string(),
            state.asp_audience.as_deref(),
        )
    })
    .await?;
    Ok((StatusCode::ACCEPTED, Json(operation)))
}

async fn operation(
    State(state): State<Shared>,
    RoutePath(id): RoutePath<Uuid>,
) -> Api<Json<Operation>> {
    Ok(Json(
        store_blocking(move || state.store.operation(id)).await?,
    ))
}

async fn enroll(State(state): State<Shared>, Json(input): Json<Enroll>) -> Api<Json<Enrollment>> {
    if input.invitation.len() != 64 || input.csr.len() > 8192 {
        return Err(ApiError(
            StatusCode::BAD_REQUEST,
            "invalid enrollment request".into(),
        ));
    }
    let _permit = state
        .enroll_permits
        .clone()
        .try_acquire_owned()
        .map_err(|_| {
            ApiError(
                StatusCode::TOO_MANY_REQUESTS,
                "too many concurrent enrollment requests".into(),
            )
        })?;
    let enrollment = tokio::task::spawn_blocking(move || {
        state.store.enroll(
            &digest(input.invitation.as_bytes()),
            &input.csr,
            &input.capacity,
            input.pool_id,
            |id| new_client_certificate(&state.agent_ca, &state.agent_ca_key, &input.csr, id),
        )
    })
    .await
    .map_err(anyhow::Error::from)?
    .map_err(|error| {
        if error.downcast_ref::<std::io::Error>().is_some()
            || error.downcast_ref::<rusqlite::Error>().is_some()
        {
            tracing::warn!(%error, "agent enrollment failed");
            ApiError(
                StatusCode::INTERNAL_SERVER_ERROR,
                "enrollment failed".into(),
            )
        } else {
            ApiError::from(error)
        }
    })?;
    Ok(Json(enrollment))
}

// Allow a privileged host to authenticate an Agent-written issuer change
// using the pinned ASP endpoint and the exact client certificate.
async fn confirm_agent_identity(
    State(state): State<Shared>,
    RoutePath(id): RoutePath<Uuid>,
    Extension(peer): Extension<PeerCertificate>,
) -> Api<StatusCode> {
    let denied = || ApiError(StatusCode::FORBIDDEN, "unregistered Agent identity".into());
    let certificate = peer.0.ok_or_else(denied)?;
    tokio::task::spawn_blocking(move || state.store.confirm_agent_identity(id, &certificate))
        .await
        .map_err(|_| denied())?
        .map_err(|_| denied())?;
    Ok(StatusCode::NO_CONTENT)
}

async fn renew_enrollment(
    State(state): State<Shared>,
    RoutePath(id): RoutePath<Uuid>,
    Extension(peer): Extension<PeerCertificate>,
    Json(input): Json<RenewEnrollment>,
) -> Api<Json<Enrollment>> {
    let certificate = peer.0.ok_or_else(|| {
        ApiError(
            StatusCode::UNAUTHORIZED,
            "Agent client certificate required".into(),
        )
    })?;
    if input.csr.len() > 8192 {
        return Err(ApiError(
            StatusCode::BAD_REQUEST,
            "invalid renewal request".into(),
        ));
    }
    let enrollment = store_blocking(move || {
        state
            .store
            .renew_pool_certificate(id, &certificate, &input.csr, |id| {
                new_client_certificate(&state.agent_ca, &state.agent_ca_key, &input.csr, id)
            })
    })
    .await?;
    Ok(Json(enrollment))
}

async fn poll(
    State(state): State<Shared>,
    RoutePath(id): RoutePath<Uuid>,
    Extension(peer): Extension<PeerCertificate>,
    spki: Option<Extension<PeerSpkiSha256>>,
    Json(input): Json<Poll>,
) -> Api<Json<Option<DeliveredTask>>> {
    let certificate = peer.0.ok_or_else(|| {
        ApiError(
            StatusCode::UNAUTHORIZED,
            "Agent client certificate required".into(),
        )
    })?;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    let busy = input.busy;
    let invite_capable = input.managed_service_invite_v1;
    let direct_capable = input.fresh_asp_deployment_v1;
    {
        let state = state.clone();
        let certificate = certificate.clone();
        let spki = spki.map(|Extension(key)| key.0);
        tokio::task::spawn_blocking(move || {
            state.store.record_poll(id, &certificate, spki, &input)
        })
        .await
        .map_err(anyhow::Error::from)?
        .map_err(agent_access_error)?;
    }
    if busy {
        return Ok(Json(None));
    }
    let runtime = tokio::runtime::Handle::current();
    loop {
        let task = {
            let state = state.clone();
            let certificate = certificate.clone();
            let runtime = runtime.clone();
            tokio::task::spawn_blocking(move || {
                state.store.poll_with_grants(
                    id,
                    &certificate,
                    invite_capable,
                    direct_capable,
                    state.asp_audience.as_deref(),
                    |task| runtime.block_on(state.admission.offer(task)),
                    |deployment| apply_network_grants(&state.catalog, deployment),
                )
            })
            .await
            .map_err(anyhow::Error::from)?
            .map_err(agent_access_error)?
        };
        if task.is_some() || tokio::time::Instant::now() >= deadline {
            return Ok(Json(task));
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
}

fn apply_network_grants(
    catalog: &Catalog,
    deployment: &mut crate::protocol::Deployment,
) -> Result<()> {
    if matches!(
        deployment.package.profile.as_str(),
        "actr.component/1" | "actr.container/1"
    ) {
        let digest = &deployment.package.service.sha256;
        let file = std::fs::File::open(catalog.path(digest)?)?;
        let grants =
            asp_protocol::artifact::network_grants(&file, &deployment.workload_config, digest)?;
        deployment.public_https = grants.public_https;
        deployment.streaming_https = grants.streaming_https;
        deployment.http_terminals = grants.http_terminals;
    }
    Ok(())
}

fn agent_access_error(error: anyhow::Error) -> ApiError {
    let message = error.to_string();
    if message == "Agent certificate is not registered for this resource pool" {
        ApiError(StatusCode::FORBIDDEN, message)
    } else {
        ApiError::from(error)
    }
}

async fn redeem_service_invite(
    State(state): State<Shared>,
    RoutePath((pool, service)): RoutePath<(Uuid, Uuid)>,
    Extension(peer): Extension<PeerCertificate>,
    body: axum::body::Bytes,
) -> Api<Json<ServiceAdmissionReceipt>> {
    let certificate = peer.0.ok_or_else(|| {
        ApiError(
            StatusCode::UNAUTHORIZED,
            "Agent client certificate required".into(),
        )
    })?;
    let request = MembershipRequest::parse(&body)
        .map_err(|_| ApiError(StatusCode::BAD_REQUEST, "Invalid Service proof".into()))?;
    let operation = request
        .managed_task
        .as_ref()
        .and_then(|task| Uuid::parse_str(&task.operation_id).ok())
        .ok_or_else(|| ApiError(StatusCode::BAD_REQUEST, "Missing Service task".into()))?;
    let runtime = tokio::runtime::Handle::current();
    let result = tokio::task::spawn_blocking(move || {
        let audience = state.asp_audience.as_deref().unwrap_or_default();
        state.store.with_invite_task(
            pool,
            &certificate,
            service,
            operation,
            audience,
            |task, local_manifest| {
                let manifest = match local_manifest {
                    Some(digest) => digest,
                    None => state
                        .catalog
                        .service_manifest_digest(&task.deployment.package)?,
                };
                runtime.block_on(state.admission.redeem(&task, &request, &manifest))
            },
        )
    })
    .await
    .map_err(anyhow::Error::from)?
    .map_err(agent_access_error)?;
    Ok(Json(result))
}

async fn package_download(
    State(state): State<Shared>,
    progress: Option<Extension<PackageProgress>>,
    RoutePath(name): RoutePath<String>,
) -> Api<Response> {
    let missing = |_| ApiError(StatusCode::NOT_FOUND, "unknown built-in package".into());
    let digest = name.strip_suffix(".actr").ok_or_else(|| missing(()))?;
    let path = state.catalog.path(digest).map_err(|_| missing(()))?;
    let file = tokio::fs::File::open(path).await.map_err(|_| missing(()))?;
    let size = file.metadata().await.map_err(|_| missing(()))?.len();
    Ok((
        [
            (header::CONTENT_TYPE, "application/octet-stream".into()),
            (header::CONTENT_LENGTH, size.to_string()),
        ],
        PackageProgress::body(file, progress.map(|Extension(value)| value)),
    )
        .into_response())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn admin_services_expose_app_id_without_changing_stored_realm() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let store = Store::open(&directory.path().join("asp.db"))?;
        let package = crate::protocol::Package {
            name: "Notes".into(),
            profile: "actr.component/1".into(),
            service: crate::protocol::Artifact {
                sha256: "a".repeat(64),
                actor_type: "publisher.example/notes@1.0.0".into(),
                public_key: String::new(),
                key_id: String::new(),
            },
            front: None,
            publisher_id: None,
        };
        let resources = crate::protocol::Resources::for_profile(&package.profile);
        let capacity = crate::protocol::Capacity {
            backend: crate::protocol::Backend::Vm,
            architecture: "x86_64".into(),
            cpu_millis: resources.cpu_millis,
            memory_bytes: resources.memory_bytes,
            storage_bytes: resources.storage_bytes,
            profiles: vec![package.profile.clone()],
            storage_class: None,
            kubernetes: None,
        };
        store.invite("Test pool", "invitation")?;
        let pool = store
            .enroll("invitation", "csr", &capacity, None, |id| {
                Ok(crate::store::test_issuance(
                    id,
                    "certificate",
                    "fingerprint",
                ))
            })?
            .pool_id;
        store.enable_pool(pool, true)?;
        store.poll(pool, "fingerprint", &capacity, &[], &[], true)?;
        let key = directory.path().join("workload-key");
        std::fs::write(&key, "ab".repeat(32))?;
        let config = crate::workload_config::test_config();
        let grants = BTreeMap::from([(package.service.sha256.clone(), config.terminals.clone())]);
        let store = store.with_workload_config(Some(&key), BTreeMap::from([(pool, grants)]))?;
        let mut service = store.prepare_configured(
            package,
            "Notes".into(),
            pool,
            resources,
            ("test", "test"),
            config,
        )?;
        assert_eq!(admin_service(service.clone())?["app_id"], Value::Null);

        service.realm = Some("notes@acme.com".into());
        let stored = serde_json::to_value(&service)?;
        let admin = admin_service(service)?;
        assert_eq!(stored["realm"], "notes@acme.com");
        assert_eq!(admin["app_id"], stored["realm"]);
        assert_eq!(admin["id"], stored["id"]);
        assert!(admin.get("realm").is_none());
        assert_eq!(admin["workload_configured"], true);
        assert!(admin.get("workload_config").is_none());
        assert!(admin.get("http_terminals").is_none());
        assert!(!admin.to_string().contains("private-endpoint"));
        assert!(!admin.to_string().contains("test-credential"));
        Ok(())
    }

    #[test]
    fn inline_graph_is_checked_before_reserving_services() -> Result<()> {
        let mut selection: actr_protocol::app_profile::AppPackageSelection =
            serde_json::from_value(json!({
                "primary_package":"api", "front_package":"ui", "packages":{
                    "ui":{"href":"https://acme.com/ui.actr","type":"acme.com/ui@1.0.0","sha256":"a".repeat(64),"dependencies":{"service":"api"}},
                    "api":{"href":"https://acme.com/api.actr","type":"acme.com/api@1.0.0","sha256":"b".repeat(64),"dependencies":{"job":"worker"}},
                    "worker":{"href":"https://acme.com/worker.actr","type":"acme.com/worker@1.0.0","sha256":"c".repeat(64)}
                }
            }))?;
        let specs = BTreeMap::from([("api".to_owned(), ()), ("worker".to_owned(), ())]);
        assert_eq!(service_order(&selection, &specs)?, ["worker", "api"]);
        for target in ["api", "worker", "ui", "missing"] {
            selection
                .packages
                .get_mut("worker")
                .unwrap()
                .dependencies
                .insert("next".into(), target.into());
            if target == "api" {
                // The generic App Profile contract allows this graph.
                selection.check().unwrap();
            }
            assert!(service_order(&selection, &specs).is_err(), "{target}");
        }
        Ok(())
    }

    #[test]
    fn managed_graph_accepts_the_profiles_complete_package_limit() -> Result<()> {
        let mut packages = serde_json::Map::new();
        let mut services = BTreeMap::new();
        packages.insert(
            "ui".into(),
            json!({
                "href":"https://acme.example/ui.actr", "type":"acme.example/ui@1.0.0",
                "sha256":"ff".repeat(32), "dependencies":{"service":"service0"}
            }),
        );
        for i in 0..31 {
            let name = format!("service{i}");
            packages.insert(
                name.clone(),
                json!({
                    "href":format!("https://acme.example/{name}.actr"),
                    "type":format!("acme.example/{name}@1.0.0"),
                    "sha256":format!("{i:02x}").repeat(32)
                }),
            );
            services.insert(name, ());
        }
        let selection: actr_protocol::app_profile::AppPackageSelection =
            serde_json::from_value(json!({
                "primary_package":"service0", "front_package":"ui", "packages":packages
            }))?;
        selection.check().map_err(anyhow::Error::msg)?;
        assert_eq!(service_order(&selection, &services)?.len(), 31);
        Ok(())
    }

    #[test]
    fn invite_only_composition_keeps_instance_type_digest_and_dag_checks() -> Result<()> {
        assert!(!supports_dependencies("actr.native/1", true));
        assert!(supports_dependencies("actr.native/1", false));
        for api_profile in ["actr.component/1", "actr.container/1"] {
            for worker_profile in ["actr.component/1", "actr.container/1"] {
                check_invite_only_composition(api_profile, worker_profile)?;
            }
        }
        Ok(())
    }

    fn check_invite_only_composition(api_profile: &str, worker_profile: &str) -> Result<()> {
        let directory = tempfile::tempdir()?;
        let store = Store::open(&directory.path().join("asp.db"))?;
        let capacity = crate::protocol::Capacity {
            backend: crate::protocol::Backend::Vm,
            architecture: "x86_64".into(),
            cpu_millis: 16000,
            memory_bytes: 32 * 1024 * 1024 * 1024,
            storage_bytes: 32 * 1024 * 1024 * 1024,
            profiles: vec![api_profile.into()],
            storage_class: None,
            kubernetes: None,
        };
        store.invite("Test pool", "invitation")?;
        let pool = store
            .enroll("invitation", "csr", &capacity, None, |id| {
                Ok(crate::store::test_issuance(
                    id,
                    "certificate",
                    "fingerprint",
                ))
            })?
            .pool_id;
        store.enable_pool(pool, true)?;
        store.poll(pool, "fingerprint", &capacity, &[], &[], true)?;
        let capacity = crate::protocol::Capacity {
            profiles: vec![worker_profile.into()],
            ..capacity
        };
        store.invite("Second pool", "invitation-two")?;
        let second = store
            .enroll("invitation-two", "csr-two", &capacity, None, |id| {
                Ok(crate::store::test_issuance(
                    id,
                    "certificate-two",
                    "fingerprint-two",
                ))
            })?
            .pool_id;
        store.enable_pool(second, true)?;
        store.poll(second, "fingerprint-two", &capacity, &[], &[], true)?;
        let mut packages = serde_json::Map::new();
        let mut ids = BTreeMap::new();
        for (name, digest, selected_pool, profile) in [
            ("api", "a", pool, api_profile),
            ("worker", "b", second, worker_profile),
        ] {
            let actor_type = format!("acme.com/{name}@1.0.0");
            let package = crate::protocol::Package {
                name: name.into(),
                profile: profile.into(),
                service: crate::protocol::Artifact {
                    sha256: digest.repeat(64),
                    actor_type: actor_type.clone(),
                    public_key: String::new(),
                    key_id: String::new(),
                },
                front: None,
                publisher_id: None,
            };
            let resources = crate::protocol::Resources::for_profile(&package.profile);
            let service =
                store.prepare(package, name.into(), selected_pool, resources, name, name)?;
            assert_eq!(service.pool_id, Some(selected_pool));
            ids.insert(name.to_owned(), service.id);
            packages.insert(name.into(),json!({"href":format!("https://acme.com/{name}.actr"),"type":actor_type,"sha256":digest.repeat(64)}));
        }
        packages.insert("ui".into(),json!({"href":"https://acme.com/ui.actr","type":"acme.com/ui@1.0.0","sha256":"c".repeat(64)}));
        packages.get_mut("api").unwrap()["dependencies"] = json!({"worker":"worker"});
        let mut selection: actr_protocol::app_profile::AppPackageSelection =
            serde_json::from_value(
                json!({"primary_package":"api","front_package":"ui","packages":packages}),
            )?;
        let primary = ids.remove("api").unwrap();
        assert_eq!(
            application_services(&store, &selection, primary, &ids, false, "acme.com")?.len(),
            2
        );
        assert_eq!(
            application_services(&store, &selection, primary, &ids, true, "acme.com")?.len(),
            2
        );
        let mut reused = ids.clone();
        reused.insert("worker".into(), primary);
        assert!(
            application_services(&store, &selection, primary, &reused, false, "acme.com").is_err()
        );
        selection
            .packages
            .get_mut("worker")
            .unwrap()
            .dependencies
            .insert("api".into(), "api".into());
        assert!(
            application_services(&store, &selection, primary, &ids, false, "acme.com").is_err()
        );
        selection
            .packages
            .get_mut("worker")
            .unwrap()
            .dependencies
            .clear();
        selection.packages.get_mut("worker").unwrap().r#type = "acme.com/api@1.0.0".into();
        assert!(
            application_services(&store, &selection, primary, &ids, false, "acme.com").is_err()
        );
        selection.packages.get_mut("worker").unwrap().r#type = "acme.com/worker@1.0.0".into();
        selection.packages.get_mut("worker").unwrap().sha256 = "f".repeat(64);
        assert!(
            application_services(&store, &selection, primary, &ids, false, "acme.com").is_err()
        );
        Ok(())
    }

    #[test]
    fn internal_dispatch_uses_the_listener_port_and_public_hostname() -> Result<()> {
        let public_url = Url::parse("https://asp.example:9443/")?;
        let (url, addr) = dispatch_target(&public_url, "0.0.0.0:8443".parse()?)?;
        assert_eq!(
            url.as_str(),
            "https://asp.example:8443/v1/internal/application-deployments"
        );
        assert_eq!(addr, "127.0.0.1:8443".parse::<SocketAddr>()?);
        assert_eq!(public_url.port(), Some(9443));

        let public_url = Url::parse("https://192.0.2.1:9443/")?;
        let (url, addr) = dispatch_target(&public_url, "[::]:8443".parse()?)?;
        assert_eq!(
            url.as_str(),
            "https://[::1]:8443/v1/internal/application-deployments"
        );
        assert_eq!(addr, "[::1]:8443".parse::<SocketAddr>()?);
        Ok(())
    }

    #[test]
    fn local_publisher_origin_matches_same_domain_regardless_of_port() {
        let same = Url::parse("https://asp-demo.example/").unwrap();
        let explicit_443 = Url::parse("https://ASP-DEMO.example:443/").unwrap();
        let different_port = Url::parse("https://asp-demo.example:8443/").unwrap();
        let other = Url::parse("https://publisher.example/").unwrap();
        assert!(is_local_publisher_origin(&same, "asp-demo.example"));
        assert!(is_local_publisher_origin(&explicit_443, "asp-demo.example"));
        assert!(is_local_publisher_origin(
            &different_port,
            "asp-demo.example"
        ));
        assert!(!is_local_publisher_origin(&other, "asp-demo.example"));
    }

    #[test]
    fn local_release_allows_open_and_closed_with_matching_ref_only() -> Result<()> {
        use actr_pack::{
            ActrPackageManifest,
            egress::PRIVACY_CONTRACT_PATH,
            oci::{ACTR_RECEIVE, DATA_READ_ONLY, GPU_CUDA},
        };
        use base64::{Engine, engine::general_purpose::STANDARD};
        use ed25519_dalek::{Signer, SigningKey};
        use sha2::{Digest, Sha256};

        let directory = tempfile::tempdir()?;
        let store = Store::open(&directory.path().join("asp.db"))?;
        let capacity = crate::protocol::Capacity {
            backend: crate::protocol::Backend::Vm,
            architecture: "x86_64".into(),
            cpu_millis: 8000,
            memory_bytes: 16 << 30,
            storage_bytes: 16 << 30,
            profiles: vec!["actr.container/1".into()],
            storage_class: None,
            kubernetes: None,
        };
        store.invite("Local pool", "local-invitation")?;
        let pool = store
            .enroll("local-invitation", "csr", &capacity, None, |id| {
                Ok(crate::store::test_issuance(
                    id,
                    "certificate",
                    "fingerprint",
                ))
            })?
            .pool_id;
        store.enable_pool(pool, true)?;
        store.poll(pool, "fingerprint", &capacity, &[], &[], true)?;

        let entry = |path: &str, role: &str, media: &str, bytes: &[u8]| {
            json!({
                "path": path,
                "role": role,
                "media-type": media,
                "size": bytes.len(),
                "sha256": hex::encode(Sha256::digest(bytes)),
            })
        };
        let publisher = SigningKey::from_bytes(&[42; 32]);
        let pk = publisher.verifying_key().to_bytes();
        let operator = SigningKey::from_bytes(&[21; 32]);
        let key_id = actr_pack::compute_key_id(&pk);
        let oci_hex = "04".repeat(32);
        let digest = "01".repeat(32);
        let manifest: ActrPackageManifest = serde_json::from_value(json!({
            "format": "actr-package/2",
            "actr": {"publisher": "example.org", "name": "model", "version": "1.0.0"},
            "workload": {
                "profile": "actr.container/1",
                "entry": "bin/model.oci.tar",
                "rpc-contract": "proto/model.proto",
                "oci": {
                    "digest": format!("sha256:{oci_hex}"),
                    "platform": "linux/amd64",
                    "ipc": "actr.oci-ipc/1",
                    "args": ["/app/model"]
                }
            },
            "host": {
                "profile": "actr.oci-host/1",
                "api": "1.0.0",
                "required-capabilities": [GPU_CUDA, DATA_READ_ONLY, ACTR_RECEIVE]
            },
            "dependencies": {},
            "signature": {"algorithm": "ed25519", "key-id": key_id},
            "files": [
                entry("bin/model.oci.tar", "workload", "application/x-tar", b"oci"),
                entry("proto/model.proto", "contract", "text/plain", b"model"),
                entry(PRIVACY_CONTRACT_PATH, "contract", "application/toml", b"privacy"),
                entry("resources/model.index", "resource", "application/octet-stream", b"index"),
                entry("resources/model/config.json", "resource", "application/octet-stream", b"config"),
            ]
        }))?;
        let raw = manifest.to_toml()?;
        let sig = publisher.sign(raw.as_bytes()).to_bytes().to_vec();
        let service_id = Uuid::new_v4();
        let audience = "pool.example";
        let release = asp_protocol::local::Release {
            package_ref: "model".into(),
            service_id,
            pool_id: pool,
            audience: audience.into(),
            policy: actr_protocol::verifier::compute::POLICY_VERSION.into(),
            public_only: true,
            guest_log: false,
            issued_ms: actr_protocol::verifier::now_ms() - 1000,
            generation: 1,
            package: crate::protocol::Package {
                name: "demo-model".into(),
                profile: "actr.container/1".into(),
                publisher_id: None,
                front: None,
                service: crate::protocol::Artifact {
                    actor_type: "example.org/model@1.0.0".into(),
                    public_key: STANDARD.encode(pk),
                    key_id,
                    sha256: digest.clone(),
                },
            },
            size: 32768,
            resources: crate::protocol::Resources::for_profile("actr.container/1"),
            manifest_sha256: hex::encode(Sha256::digest(raw.as_bytes())),
            rpc_sha256: hex::encode(Sha256::digest(b"model")),
            oci_sha256: oci_hex,
            model_sha256: hex::encode(Sha256::digest(b"index")),
            hardware_profile_sha256: "06".repeat(32),
        };
        store.prepare_local(
            &release.sign(&operator)?,
            &operator.verifying_key(),
            &raw,
            &sig,
            None,
        )?;
        let matching: actr_protocol::app_profile::AppPackageSelection = serde_json::from_value(
            json!({
                "primary_package": "model",
                "front_package": "ui",
                "packages": {
                    "ui": {"href": "https://pool.example/ui.actr", "type": "example.org/ui@1.0.0", "sha256": "03".repeat(32)},
                    "model": {"href": format!("https://pool.example/packages/{digest}.actr"), "type": "example.org/model@1.0.0", "sha256": digest}
                }
            }),
        )?;
        let deps = BTreeMap::new();
        assert_eq!(
            application_services(&store, &matching, service_id, &deps, false, audience)?.len(),
            1
        );
        assert_eq!(
            application_services(&store, &matching, service_id, &deps, true, audience)?.len(),
            1
        );
        let mismatched: actr_protocol::app_profile::AppPackageSelection = serde_json::from_value(
            json!({
                "primary_package": "other",
                "front_package": "ui",
                "packages": {
                    "ui": {"href": "https://pool.example/ui.actr", "type": "example.org/ui@1.0.0", "sha256": "03".repeat(32)},
                    "other": {"href": format!("https://pool.example/packages/{digest}.actr"), "type": "example.org/model@1.0.0", "sha256": digest}
                }
            }),
        )?;
        assert!(
            application_services(&store, &mismatched, service_id, &deps, true, audience).is_err()
        );
        assert!(
            application_services(&store, &mismatched, service_id, &deps, false, audience).is_err()
        );
        Ok(())
    }
}
