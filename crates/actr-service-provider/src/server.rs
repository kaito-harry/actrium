use std::{
    collections::{BTreeMap, HashMap, HashSet},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::Duration,
};

use crate::{
    catalog::Catalog,
    loran::Loran,
    protocol::{
        Action, DeploymentReceipt, DispatchApplication, Enroll, Enrollment, ManagedInventory,
        ManagedPool, ManagedService, Poll, PreparePublished, PreparedService, StartPublished, Task,
    },
    publishers::{ConsolePublishers, PublisherSummary, RegisterPublisher, Release},
    store::{ApplicationService, Operation, Pool, Service, Store, now},
    tls::{Listener, PeerCertificate, digest, new_client_certificate},
};
use anyhow::{Context, Result, ensure};
use argon2::{Argon2, PasswordHash, PasswordVerifier};
use axum::{
    Extension, Json, Router,
    body::Body,
    extract::{Path as RoutePath, State},
    http::{HeaderMap, StatusCode, header},
    middleware::{self, Next},
    response::{Html, IntoResponse, Response},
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
    pub admin_password_hash: PathBuf,
    pub tls_certificate: PathBuf,
    pub tls_private_key: PathBuf,
    pub agent_ca: PathBuf,
    pub agent_ca_key: PathBuf,
    pub loran_url: Url,
    pub loran_password_file: PathBuf,
    pub loran_ca: Option<PathBuf>,
    pub realm_signing_keys: PathBuf,
    pub public_https: BTreeMap<String, BTreeMap<String, String>>,
    pub realm_domain: String,
}

/// Shared ASP state for the HTTPS listener and the host's authenticated admin routes.
#[derive(Clone)]
pub struct Server {
    state: Shared,
    public_url: Url,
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
    catalog: Catalog,
    publishers: ConsolePublishers,
    loran: Loran,
    admin_password_hash: String,
    sessions: Mutex<Sessions>,
    origin: String,
    domain: String,
    agent_ca: PathBuf,
    agent_ca_key: PathBuf,
    dispatch_token: String,
    public_https: BTreeMap<String, BTreeMap<String, String>>,
}

#[derive(Default)]
struct Sessions {
    active: HashMap<String, u64>,
    login_attempts: Vec<u64>,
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
        Self(StatusCode::CONFLICT, error.to_string())
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.0, Json(json!({"error":self.1}))).into_response()
    }
}

impl Server {
    pub async fn bind(config: Config) -> Result<(Self, Listener)> {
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
        let admin_password_hash = read_string(&config.admin_password_hash)?;
        let parsed = PasswordHash::new(&admin_password_hash)
            .map_err(|_| anyhow::anyhow!("invalid administrator password hash"))?;
        ensure!(
            parsed.algorithm.as_str() == "argon2id",
            "administrator password hash must use Argon2id"
        );
        let state = Arc::new(App {
            store: Store::open(&config.database)?,
            catalog: config
                .catalog
                .map(Catalog::load)
                .transpose()?
                .unwrap_or_default()
                .with_cache(config.database.with_extension("packages"))?,
            publishers: ConsolePublishers::new()?,
            loran: Loran::new(
                config.loran_url,
                read_string(&config.loran_password_file)?,
                config.loran_ca.as_deref(),
                serde_json::from_slice(&std::fs::read(config.realm_signing_keys)?)?,
                config.realm_domain.clone(),
                config.public_url.clone(),
            )?,
            admin_password_hash,
            sessions: Mutex::default(),
            origin: config.public_url.origin().ascii_serialization(),
            domain: config.realm_domain,
            agent_ca: config.agent_ca.clone(),
            agent_ca_key: config.agent_ca_key,
            dispatch_token: format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple()),
            public_https: config.public_https,
        });
        let listener = Listener::bind(
            config.listen,
            &config.tls_certificate,
            &config.tls_private_key,
            &config.agent_ca,
        )
        .await?;
        let internal_ip = match config.listen.ip() {
            IpAddr::V4(ip) if ip.is_unspecified() => Ipv4Addr::LOCALHOST.into(),
            IpAddr::V6(ip) if ip.is_unspecified() => Ipv6Addr::LOCALHOST.into(),
            ip => ip,
        };
        let dispatch_client = reqwest::Client::builder()
            .use_rustls_tls()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(75))
            .resolve(
                config
                    .public_url
                    .host_str()
                    .context("ASP origin has no host")?,
                SocketAddr::new(internal_ip, config.listen.port()),
            )
            .build()?;
        Ok((
            Self {
                state,
                public_url: config.public_url,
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

    pub async fn serve(self, listener: Listener, cancel: CancellationToken) -> Result<()> {
        tokio::select! {
            result = listener.serve(router(self.state.clone()), cancel) => result,
            () = reconcile(self.state) => Ok(()),
        }
    }
}

fn router(state: Shared) -> Router {
    let admin = Router::new()
        .route("/v1/dashboard", get(dashboard))
        .route("/v1/logout", post(logout))
        .route("/v1/publishers", get(publishers).post(register_publisher))
        .route("/v1/publishers/{id}/packages", get(publisher_packages))
        .route("/v1/invitations", post(invite))
        .route("/v1/pools/{id}/enable", post(enable))
        .route("/v1/services", post(prepare))
        .route("/v1/services/{id}/front", post(attach_front))
        .route("/v1/services/{id}/reserve", post(reserve))
        .route("/v1/services/{id}/lease", post(edit_lease))
        .route("/v1/services/{id}/initialize", post(initialize))
        .route("/v1/services/{id}/actions", post(action))
        .route("/v1/services/{id}/owner-invite", get(owner_invite))
        .route("/v1/operations/{id}", get(operation))
        .route_layer(middleware::from_fn_with_state(state.clone(), require_admin));
    Router::new()
        .route("/", get(|| async { Html(include_str!("dashboard.html")) }))
        .route(
            "/assets/dashboard.css",
            get(|| async {
                (
                    [(header::CONTENT_TYPE, "text/css; charset=utf-8")],
                    include_str!("dashboard.css"),
                )
            }),
        )
        .route(
            "/assets/dashboard.js",
            get(|| async {
                (
                    [(header::CONTENT_TYPE, "text/javascript; charset=utf-8")],
                    include_str!("dashboard.js"),
                )
            }),
        )
        .route("/healthz", get(|| async { "ok" }))
        .route("/v1/login", post(login))
        .route(
            "/v1/internal/application-deployments",
            post(accept_dispatch),
        )
        .route("/v1/agent/enroll", post(enroll))
        .route("/v1/agent/{id}/poll", post(poll))
        .route("/packages/{name}", get(package_download))
        .merge(admin)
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
    loop {
        interval.tick().await;
        match state.store.provisioning() {
            Ok(jobs) => {
                for (service, operation) in jobs {
                    let bindings = match state.store.dependency_bindings(&operation) {
                        Ok(Some(bindings)) => bindings,
                        Ok(None) => continue,
                        Err(error) => {
                            tracing::warn!(%error, service_id = %service.id, "could not resolve Service dependencies");
                            continue;
                        }
                    };
                    let result = state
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
                        .await;
                    let saved = match result {
                        Ok((deployment, key)) => {
                            state.store.provisioned(operation, deployment, key)
                        }
                        Err(error) => state
                            .store
                            .provisioning_failed(operation, error.to_string()),
                    };
                    if let Err(error) = saved {
                        tracing::warn!(%error, "could not record Realm provisioning result");
                    }
                }
            }
            Err(error) => tracing::warn!(%error, "could not load pending provisioning operations"),
        }
        match state.store.pending_retirement() {
            Ok(jobs) => {
                for (service, operation) in jobs {
                    let Some(realm) = service.realm.as_deref() else {
                        continue;
                    };
                    if let Err(error) = state
                        .loran
                        .retire(realm)
                        .await
                        .and_then(|()| state.store.retired(operation))
                    {
                        tracing::warn!(%error, service_id = %service.id, "Realm retirement is pending");
                    }
                }
            }
            Err(error) => tracing::warn!(%error, "could not load pending retirements"),
        }
    }
}

#[derive(Deserialize)]
struct Login {
    password: String,
}

async fn login(
    State(state): State<Shared>,
    headers: HeaderMap,
    Json(input): Json<Login>,
) -> Api<Response> {
    check_origin(&state, &headers)?;
    if input.password.len() > 1024 {
        return Err(ApiError(StatusCode::BAD_REQUEST, "invalid password".into()));
    }
    {
        let mut sessions = state
            .sessions
            .lock()
            .map_err(|_| anyhow::anyhow!("session lock failed"))?;
        sessions
            .login_attempts
            .retain(|time| now().saturating_sub(*time) < 60);
        if sessions.login_attempts.len() >= 12 {
            return Err(ApiError(
                StatusCode::TOO_MANY_REQUESTS,
                "too many login attempts".into(),
            ));
        }
        sessions.login_attempts.push(now());
    }
    let hash = state.admin_password_hash.clone();
    let valid = tokio::task::spawn_blocking(move || {
        PasswordHash::new(&hash).is_ok_and(|parsed| {
            Argon2::default()
                .verify_password(input.password.as_bytes(), &parsed)
                .is_ok()
        })
    })
    .await
    .map_err(anyhow::Error::from)?;
    if !valid {
        return Err(ApiError(
            StatusCode::UNAUTHORIZED,
            "invalid password".into(),
        ));
    }
    let token = format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());
    let mut sessions = state
        .sessions
        .lock()
        .map_err(|_| anyhow::anyhow!("session lock failed"))?;
    sessions.active.retain(|_, expires| *expires > now());
    sessions
        .active
        .insert(digest(token.as_bytes()), now() + 8 * 3600);
    Ok((
        [(
            header::SET_COOKIE,
            format!("__Host-asp={token}; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=28800"),
        )],
        StatusCode::NO_CONTENT,
    )
        .into_response())
}

fn check_origin(state: &App, headers: &HeaderMap) -> Api<()> {
    if headers
        .get(header::ORIGIN)
        .and_then(|value| value.to_str().ok())
        != Some(state.origin.as_str())
    {
        return Err(ApiError(
            StatusCode::FORBIDDEN,
            "request must originate from the ASP dashboard".into(),
        ));
    }
    Ok(())
}

async fn require_admin(
    State(state): State<Shared>,
    request: axum::extract::Request,
    next: Next,
) -> Api<Response> {
    let token = session_cookie(request.headers());
    let valid = token.is_some_and(|token| {
        state.sessions.lock().is_ok_and(|sessions| {
            sessions
                .active
                .get(&digest(token.as_bytes()))
                .is_some_and(|expiry| *expiry > now())
        })
    });
    if !valid {
        return Err(ApiError(
            StatusCode::UNAUTHORIZED,
            "administrator sign-in required".into(),
        ));
    }
    if request.method() != axum::http::Method::GET {
        check_origin(&state, request.headers())?;
    }
    Ok(next.run(request).await)
}

fn session_cookie(headers: &HeaderMap) -> Option<&str> {
    headers
        .get(header::COOKIE)
        .and_then(|value| value.to_str().ok())
        .and_then(|cookies| {
            cookies
                .split(';')
                .find_map(|cookie| cookie.trim().strip_prefix("__Host-asp="))
        })
}

async fn logout(State(state): State<Shared>, headers: HeaderMap) -> Api<Response> {
    if let Some(token) = session_cookie(&headers) {
        state
            .sessions
            .lock()
            .map_err(|_| anyhow::anyhow!("session lock failed"))?
            .active
            .remove(&digest(token.as_bytes()));
    }
    Ok((
        [(
            header::SET_COOKIE,
            "__Host-asp=; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=0",
        )],
        StatusCode::NO_CONTENT,
    )
        .into_response())
}

async fn dashboard(State(state): State<Shared>) -> Api<Json<Value>> {
    Ok(Json(json!({
        "packages": state.catalog.packages, "pools": state.store.pools()?,
        "publishers": state.store.publishers()?,
        "services": state.store.services()?, "operations": state.store.operations()?,
    })))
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
                    id: service.id,
                    name: service.name,
                    state: service.state,
                    realm: service.realm?,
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
            .filter(|pool| pool.online && pool.enabled)
            .map(|pool| ManagedPool {
                id: pool.id,
                name: pool.name,
                available: crate::protocol::Resources::from_capacity(&pool.capacity)
                    .remaining(allocated.get(&pool.id).copied().unwrap_or_default()),
                profiles: pool.capacity.profiles,
            })
            .collect();
        Ok(ManagedInventory {
            provider: state.domain.clone(),
            pools,
            services,
            prepared_services,
            pending_applications: Vec::new(),
        })
    }

    pub async fn prepare_published(&self, input: PreparePublished) -> Api<PreparedService> {
        let state = &self.state;
        check_name(&input.name)?;
        let key = format!("loran-prepare:{}", input.request_id);
        let fingerprint = serde_json::to_string(&input).map_err(anyhow::Error::from)?;
        let service = match state.store.prepared(&key, &fingerprint)? {
            Some(service) => service,
            None => {
                let package = state
                    .loran
                    .prepare_package(&input.service_digest, None, &state.catalog)
                    .await?;
                state
                    .store
                    .prepare(package, input.name, &key, &fingerprint)?
            }
        };
        Ok(prepared_service(&service))
    }

    pub async fn dispatch_application(
        &self,
        input: &DispatchApplication,
    ) -> Api<DeploymentReceipt> {
        let response = self
            .dispatch_client
            .post(
                self.public_url
                    .join("/v1/internal/application-deployments")
                    .map_err(anyhow::Error::from)?,
            )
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
        )?;
        self.state
            .store
            .reserve_application(input.request_id, input.pool_id, &services, hold)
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
        let operation = self.state.store.action(
            service,
            Action::Start,
            &format!("retry-managed-service:{request_id}"),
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
        let state = &self.state;
        check_name(&release.name)?;
        let key = format!("loran-deployment:{}", release.request_id);
        let fingerprint = serde_json::to_string(&release).map_err(anyhow::Error::from)?;
        let operation = match state.store.published_deployment(&key, &fingerprint)? {
            Some(operation) => operation,
            None => {
                let package = state
                    .loran
                    .prepare_published(&release, &state.catalog)
                    .await?;
                state.store.deploy_published(
                    package,
                    &release,
                    &key,
                    &fingerprint,
                    &state.domain,
                )?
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
    headers: HeaderMap,
    Json(input): Json<DispatchApplication>,
) -> Api<(StatusCode, Json<DeploymentReceipt>)> {
    let valid = headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
        .is_some_and(|value| bool::from(value.as_bytes().ct_eq(state.dispatch_token.as_bytes())));
    if !valid {
        return Err(ApiError(
            StatusCode::UNAUTHORIZED,
            "Invalid ASP dispatch credential.".into(),
        ));
    }
    let fingerprint = serde_json::to_string(&input).map_err(anyhow::Error::from)?;
    let key = format!("application:{}", input.operation_id);
    let operation = if let Some(operation) = state.store.published_deployment(&key, &fingerprint)? {
        operation
    } else {
        let value: Value =
            serde_json::from_str(&input.realm_profile).map_err(anyhow::Error::from)?;
        let realm = value["app"]["name"]
            .as_str()
            .context("missing realm name in dispatched Profile")?;
        let profile = state.loran.verify_profile(&input.realm_profile, realm)?;
        let selection = profile
            .selection
            .as_ref()
            .context("signed Profile has no package selection")?;
        if profile.app.status != actr_protocol::app_profile::AppStatus::Active {
            return Err(ApiError(
                StatusCode::CONFLICT,
                "Application Realm is not active".into(),
            ));
        }
        let open = profile.policy.membership == actr_protocol::app_profile::MembershipMode::Open;
        let services = application_services(
            &state.store,
            selection,
            input.service_id,
            &input.dependency_services,
            open,
        )?;
        state
            .store
            .launch_application(&input, services, &fingerprint, realm, open)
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

fn application_services(
    store: &Store,
    selection: &actr_protocol::app_profile::AppPackageSelection,
    primary: Uuid,
    dependencies: &BTreeMap<String, Uuid>,
    open: bool,
) -> Result<Vec<ApplicationService>> {
    anyhow::ensure!(
        open || dependencies.is_empty(),
        "applications with multiple managed Services require an Open Realm"
    );
    let mut ids = dependencies.clone();
    anyhow::ensure!(
        ids.insert(selection.primary_package.clone(), primary)
            .is_none()
            && !ids.contains_key(&selection.front_package)
            && ids.len() + 1 == selection.packages.len(),
        "select one prepared Service for each Service package in the template"
    );
    let mut types = HashSet::new();
    let mut used_ids = HashSet::new();
    let mut resolved = HashSet::new();
    let mut services = Vec::with_capacity(ids.len());
    while resolved.len() < ids.len() {
        let prior = resolved.len();
        for (name, id) in &ids {
            if resolved.contains(name) {
                continue;
            }
            let package = selection
                .packages
                .get(name)
                .context("unknown Service reference")?;
            anyhow::ensure!(
                package
                    .dependencies
                    .values()
                    .all(|name| ids.contains_key(name)),
                "managed Services must depend on other managed Services"
            );
            if !package
                .dependencies
                .values()
                .all(|name| resolved.contains(name))
            {
                continue;
            }
            let prepared = store.service(*id)?;
            anyhow::ensure!(
                used_ids.insert(*id) && types.insert(package.r#type.clone()),
                "managed Services require distinct prepared instances and Actr types"
            );
            anyhow::ensure!(
                package.fixed_digest() == Some(prepared.package.service.sha256.as_str())
                    && package.r#type == prepared.package.service.actor_type,
                "prepared Service does not match the application template"
            );
            anyhow::ensure!(
                package.dependencies.is_empty() || prepared.package.profile == "actr.component/1",
                "managed dependency egress requires a WASM component Service"
            );
            services.push(ApplicationService {
                id: *id,
                artifact: prepared.package.service,
                dependencies: package
                    .dependencies
                    .iter()
                    .map(|(alias, reference)| (alias.clone(), ids[reference]))
                    .collect(),
            });
            resolved.insert(name.clone());
        }
        anyhow::ensure!(
            resolved.len() > prior,
            "managed Service dependencies contain a cycle"
        );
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
    }
}

async fn publishers(State(state): State<Shared>) -> Api<Json<Vec<PublisherSummary>>> {
    Ok(Json(state.store.publishers()?))
}

async fn register_publisher(
    State(state): State<Shared>,
    Json(input): Json<RegisterPublisher>,
) -> Api<(StatusCode, Json<PublisherSummary>)> {
    let publisher = input.validate()?;
    state.publishers.releases(&publisher).await?;
    state.store.add_publisher(&publisher)?;
    Ok((StatusCode::CREATED, Json(publisher.summary)))
}

async fn publisher_packages(
    State(state): State<Shared>,
    RoutePath(id): RoutePath<Uuid>,
) -> Api<Json<Vec<Release>>> {
    let publisher = state.store.publisher(id)?;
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
    state.store.invite(&input.name, &digest(token.as_bytes()))?;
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
    state.store.enable_pool(id, input.enabled)?;
    Ok(Json(state.store.pools()?))
}

#[derive(Deserialize)]
struct Prepare {
    name: String,
    package: String,
    request_id: Uuid,
    publisher_id: Option<Uuid>,
    front: Option<String>,
}

async fn prepare(State(state): State<Shared>, Json(input): Json<Prepare>) -> Api<Json<Service>> {
    check_name(&input.name)?;
    let key = input.request_id.to_string();
    let fingerprint = serde_json::to_string(&(
        "prepare",
        &input.name,
        &input.package,
        input.publisher_id,
        &input.front,
    ))
    .map_err(anyhow::Error::from)?;
    if let Some(service) = state.store.prepared(&key, &fingerprint)? {
        return Ok(Json(service));
    }
    let package = if let Some(id) = input.publisher_id {
        let publisher = state.store.publisher(id)?;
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
        let verification = package.clone();
        let catalog = state.clone();
        tokio::task::spawn_blocking(move || catalog.catalog.verify(&verification))
            .await
            .map_err(anyhow::Error::from)??;
        package
    };
    Ok(Json(state.store.prepare(
        package,
        input.name,
        &key,
        &fingerprint,
    )?))
}

#[derive(Deserialize)]
struct AttachFront {
    sha256: String,
}

async fn attach_front(
    State(state): State<Shared>,
    RoutePath(id): RoutePath<Uuid>,
    Json(input): Json<AttachFront>,
) -> Api<Json<Service>> {
    let service = state.store.service(id)?;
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
    let stored = state.store.publisher(publisher)?;
    let digest = &service.package.service.sha256;
    let package = state
        .publishers
        .prepare(&stored, digest, Some(&input.sha256), &state.catalog)
        .await?;
    let front = package.front.context("matching Front was not prepared")?;
    Ok(Json(
        state.store.attach_front(id, publisher, digest, front)?,
    ))
}

#[derive(Deserialize)]
struct Reserve {
    pool_id: Uuid,
}

async fn reserve(
    State(state): State<Shared>,
    RoutePath(id): RoutePath<Uuid>,
    Json(input): Json<Reserve>,
) -> Api<Json<Service>> {
    Ok(Json(state.store.reserve(id, input.pool_id)?))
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
) -> Api<Json<Service>> {
    Ok(Json(state.store.alter_lease(
        id,
        input.lease_id,
        input.renew,
    )?))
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
    Ok((
        StatusCode::ACCEPTED,
        Json(state.store.initialize(
            id,
            input.lease_id,
            &input.request_id.to_string(),
            &state.domain,
            input.open,
        )?),
    ))
}

async fn owner_invite(
    State(state): State<Shared>,
    RoutePath(id): RoutePath<Uuid>,
) -> Api<Json<Value>> {
    Ok(Json(json!({"invite": owner_invitation(&state, id)?})))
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

async fn action(
    State(state): State<Shared>,
    RoutePath(id): RoutePath<Uuid>,
    Json(input): Json<Change>,
) -> Api<(StatusCode, Json<Operation>)> {
    Ok((
        StatusCode::ACCEPTED,
        Json(
            state
                .store
                .action(id, input.action, &input.request_id.to_string())?,
        ),
    ))
}

async fn operation(
    State(state): State<Shared>,
    RoutePath(id): RoutePath<Uuid>,
) -> Api<Json<Operation>> {
    Ok(Json(state.store.operation(id)?))
}

async fn enroll(State(state): State<Shared>, Json(input): Json<Enroll>) -> Api<Json<Enrollment>> {
    if input.invitation.len() != 64 || input.csr.len() > 8192 {
        return Err(ApiError(
            StatusCode::BAD_REQUEST,
            "invalid enrollment request".into(),
        ));
    }
    Ok(Json(state.store.enroll(
        &digest(input.invitation.as_bytes()),
        &input.csr,
        &input.capacity,
        |id| new_client_certificate(&state.agent_ca, &state.agent_ca_key, &input.csr, id),
    )?))
}

async fn poll(
    State(state): State<Shared>,
    RoutePath(id): RoutePath<Uuid>,
    Extension(peer): Extension<PeerCertificate>,
    Json(input): Json<Poll>,
) -> Api<Json<Option<Task>>> {
    let certificate = peer.0.ok_or_else(|| {
        ApiError(
            StatusCode::UNAUTHORIZED,
            "Agent client certificate required".into(),
        )
    })?;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    let mut reports = input.reports.as_slice();
    let mut observations = input.observations.as_slice();
    loop {
        let task = state.store.poll(
            id,
            &certificate,
            &input.capacity,
            reports,
            observations,
            input.busy,
        )?;
        if input.busy || task.is_some() || tokio::time::Instant::now() >= deadline {
            return Ok(Json(task));
        }
        reports = &[];
        observations = &[];
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
}

async fn package_download(
    State(state): State<Shared>,
    RoutePath(name): RoutePath<String>,
) -> Api<Response> {
    let missing = |_| ApiError(StatusCode::NOT_FOUND, "unknown built-in package".into());
    let digest = name.strip_suffix(".actr").ok_or_else(|| missing(()))?;
    let path = state.catalog.path(digest).map_err(|_| missing(()))?;
    let file = tokio::fs::File::open(path).await.map_err(|_| missing(()))?;
    let size = file.metadata().await.map_err(|_| missing(()))?.len();
    let source = tokio_util::io::ReaderStream::new(file);
    Ok((
        [
            (header::CONTENT_TYPE, "application/octet-stream".into()),
            (header::CONTENT_LENGTH, size.to_string()),
        ],
        Body::from_stream(source),
    )
        .into_response())
}
