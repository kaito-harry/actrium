//! Embedding boundary for scoped Service egress.

use std::collections::BTreeMap;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use actr_pack::egress::{EgressPermissions, HttpsPermission, PackagePrivacyContract};
use actr_protocol::managed_egress::{ManagedActrEgress, ManagedHttpsStream, StreamBinding};
use actr_protocol::{ActrError, ActrId, ActrResult, PayloadType};
use tokio::sync::Semaphore;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use crate::request_scope::RequestScope;
use crate::workload::{HostAbiFn, HostOperation, HostOperationResult, InvocationContext};

const MAX_REQUEST: usize = 64 * 1024;
const MAX_RESPONSE: usize = 256 * 1024;
const MAX_DURATION: Duration = Duration::from_secs(5);

/// A host-owned request. All invocation identities come from the runtime.
#[derive(Clone, Copy)]
pub struct EgressRequest<'a> {
    pub invocation: &'a InvocationContext,
    pub source_package_sha256: &'a str,
    pub privacy_contract_sha256: &'a str,
    /// Signed upper bound on the data classes for this operation.
    pub data_classes: &'a [String],
    pub alias: &'a str,
    pub operation: EgressOperation<'a>,
}

/// Operations that the embedding Host must authorize against current policy.
#[derive(Clone, Copy)]
pub enum EgressOperation<'a> {
    Actr {
        route: &'a str,
        target_package_sha256: &'a str,
        target_actr_type: &'a str,
        contract_fingerprint: &'a str,
    },
    BoundHttp {
        query_policy_sha256: Option<&'a str>,
        url: &'a str,
        method: &'a str,
        bearer: bool,
    },
    Https {
        url: &'a str,
        method: &'a str,
        required: bool,
        streaming: bool,
    },
}

/// A short-lived decision from an embedding Host. The Host must cancel the
/// token when the underlying grant, security state, or applicable lease changes.
pub struct EgressPermit {
    pub expires_at: Instant,
    pub revocation: CancellationToken,
    pub target: Option<ActrId>,
}

/// The trusted application Host implements this using current instance grants,
/// verified peer facts and data provenance. Returning a permit asserts those
/// checks have passed for this operation and invocation.
pub trait EgressPolicy: Send + Sync {
    fn authorize(&self, request: EgressRequest<'_>) -> ActrResult<EgressPermit>;
    /// A legacy stream grant does not authorize use of instance-bound credentials.
    fn authorize_bound_stream(
        &self,
        _request: EgressRequest<'_>,
        _binding: StreamBinding,
    ) -> ActrResult<EgressPermit> {
        Err(deny("deployment-bound HTTPS streams are not authorized"))
    }
    /// Return the name of a Host environment variable holding a bearer token.
    /// The token itself is never exposed to the Guest.
    fn https_stream_bearer_env(&self, _request: EgressRequest<'_>) -> ActrResult<Option<String>> {
        Ok(None)
    }
    /// Check authenticated inbound caller, route and current source state.
    /// OCI supplies an empty privacy digest if the package has no Privacy Contract.
    fn authorize_inbound(
        &self,
        invocation: &InvocationContext,
        source_package_sha256: &str,
        privacy_contract_sha256: &str,
        route: &str,
    ) -> ActrResult<()>;
}

impl EgressPolicy for ManagedActrEgress {
    fn authorize(&self, request: EgressRequest<'_>) -> ActrResult<EgressPermit> {
        if request.invocation.self_id.realm != self.realm
            || request.source_package_sha256 != self.source_sha256
        {
            return Err(deny("managed egress does not match the deployed Service"));
        }
        let target = match request.operation {
            EgressOperation::Actr {
                target_package_sha256,
                target_actr_type,
                ..
            } => {
                let binding = self
                    .dependencies
                    .get(request.alias)
                    .filter(|binding| {
                        binding.package_sha256 == target_package_sha256
                            && binding.actr_type == target_actr_type
                    })
                    .ok_or_else(|| {
                        deny("dependency does not match the managed deployment grant")
                    })?;
                let target = ActrId::from_string_repr(&binding.target)
                    .map_err(|_| deny("invalid managed dependency Actr ID"))?;
                if target.realm != self.realm || target == request.invocation.self_id {
                    return Err(deny(
                        "managed dependency must be another Actr in this Realm",
                    ));
                }
                Some(target)
            }
            EgressOperation::BoundHttp {
                query_policy_sha256,
                url,
                method,
                bearer,
            } => {
                self.http_terminals
                    .get(request.alias)
                    .filter(|grant| {
                        grant.url == url
                            && grant.method == method
                            && grant.query_policy_sha256.as_deref() == query_policy_sha256
                            && grant.bearer == bearer
                            && grant.data_classes == request.data_classes
                    })
                    .ok_or_else(|| deny("HTTP terminal does not match the deployment grant"))?;
                None
            }
            EgressOperation::Https {
                url,
                method,
                streaming: false,
                ..
            } => {
                let public_get = method == "GET"
                    && request.data_classes == ["public"]
                    && self
                        .public_https
                        .get(request.alias)
                        .is_some_and(|allowed| allowed == url);
                let fixed = self.http_terminals.get(request.alias).is_some_and(|grant| {
                    !grant.bearer
                        && grant.query_policy_sha256.is_none()
                        && grant.url == url
                        && grant.method == method
                        && grant.data_classes == request.data_classes
                });
                if !public_get && !fixed {
                    return Err(deny("HTTPS terminal does not match the deployment grant"));
                }
                let parsed = url::Url::parse(url).map_err(|_| deny("invalid signed HTTPS URL"))?;
                if parsed.scheme() != "https"
                    || !parsed.username().is_empty()
                    || parsed.password().is_some()
                    || parsed.fragment().is_some()
                    || parsed.port_or_known_default() != Some(443)
                {
                    return Err(deny(
                        "HTTPS terminal URL must be a credential-free HTTPS origin on port 443",
                    ));
                }
                None
            }
            EgressOperation::Https {
                streaming: true, ..
            } => {
                return managed_stream_permit(self, request, None);
            }
        };
        Ok(EgressPermit {
            expires_at: Instant::now() + MAX_DURATION,
            revocation: CancellationToken::new(),
            target,
        })
    }

    fn authorize_bound_stream(
        &self,
        request: EgressRequest<'_>,
        binding: StreamBinding,
    ) -> ActrResult<EgressPermit> {
        managed_stream_permit(self, request, Some(binding))
    }

    fn https_stream_bearer_env(&self, request: EgressRequest<'_>) -> ActrResult<Option<String>> {
        Ok(managed_streaming_grant(self, request, None)?
            .bearer_token_env
            .clone())
    }

    fn authorize_inbound(
        &self,
        invocation: &InvocationContext,
        source_package_sha256: &str,
        _: &str,
        _: &str,
    ) -> ActrResult<()> {
        if invocation.self_id.realm != self.realm || source_package_sha256 != self.source_sha256 {
            return Err(deny("managed egress does not match the deployed Service"));
        }
        Ok(())
    }
}

fn managed_stream_permit(
    config: &ManagedActrEgress,
    request: EgressRequest<'_>,
    binding: Option<StreamBinding>,
) -> ActrResult<EgressPermit> {
    managed_streaming_grant(config, request, binding)?;
    Ok(EgressPermit {
        expires_at: Instant::now() + crate::https_stream::STREAM_LIFETIME,
        revocation: CancellationToken::new(),
        target: None,
    })
}

fn managed_streaming_grant<'a>(
    config: &'a ManagedActrEgress,
    request: EgressRequest<'_>,
    binding: Option<StreamBinding>,
) -> ActrResult<&'a ManagedHttpsStream> {
    if request.invocation.self_id.realm != config.realm
        || request.source_package_sha256 != config.source_sha256
    {
        return Err(deny("managed egress does not match the deployed Service"));
    }
    let EgressOperation::Https {
        url,
        method,
        streaming: true,
        ..
    } = request.operation
    else {
        return Err(deny("not an HTTPS stream request"));
    };
    config
        .streaming_https
        .get(request.alias)
        .filter(|grant| {
            grant.url == url
                && grant.method == method
                && grant.stream_binding == binding
                && (binding.is_none() || grant.bearer_token_env.is_none())
                && request
                    .data_classes
                    .iter()
                    .all(|class| grant.data_classes.contains(class))
        })
        .ok_or_else(|| deny("HTTPS stream does not match the managed deployment grant"))
}

pub(crate) enum HttpMode<'a> {
    Buffered,
    // OCI additionally requires a matching local grant, even with a custom policy.
    Streaming {
        local: Option<&'a actr_config::OciHttpsGrant>,
    },
}

pub(crate) struct PreparedHttp {
    pub rule: HttpsPermission,
    pub permit: EgressPermit,
    pub headers: reqwest::header::HeaderMap,
}

pub(crate) struct EgressBroker {
    policy: Arc<dyn EgressPolicy>,
    digest: String,
    contract_sha256: String,
    permissions: EgressPermissions,
    configured_http: std::collections::BTreeMap<String, actr_pack::deployment::ResolvedHttp>,
    #[cfg_attr(not(feature = "wasm-engine"), allow(dead_code))]
    locks: BTreeMap<String, actr_config::lock::LockedDependency>,
    concurrency: Semaphore,
    #[cfg(test)]
    https_fixture: Option<HttpsFixture>,
}

impl EgressBroker {
    pub(crate) fn new(
        policy: Arc<dyn EgressPolicy>,
        digest: String,
        contract: PackagePrivacyContract,
        lock: Option<&actr_config::lock::LockFile>,
    ) -> Self {
        let locks = lock
            .into_iter()
            .flat_map(|lock| &lock.dependencies)
            .map(|entry| (entry.alias.clone(), entry.clone()))
            .collect();
        Self {
            policy,
            digest,
            contract_sha256: contract.sha256,
            permissions: contract.egress,
            configured_http: Default::default(),
            locks,
            concurrency: Semaphore::new(8),
            #[cfg(test)]
            https_fixture: None,
        }
    }

    #[cfg(all(test, feature = "wasm-engine"))]
    pub(crate) fn https_fixture(&self) -> Option<HttpsFixture> {
        self.https_fixture.as_ref().map(|fixture| HttpsFixture {
            address: fixture.address,
            root: fixture.root.clone(),
        })
    }

    pub(crate) fn with_http(
        mut self,
        configured_http: std::collections::BTreeMap<String, actr_pack::deployment::ResolvedHttp>,
    ) -> Self {
        self.configured_http = configured_http;
        self
    }

    #[cfg_attr(not(feature = "wasm-engine"), allow(dead_code))]
    pub(crate) fn authorize_inbound(
        &self,
        invocation: &InvocationContext,
        route: &str,
    ) -> ActrResult<()> {
        self.policy
            .authorize_inbound(invocation, &self.digest, &self.contract_sha256, route)
    }

    #[cfg_attr(not(feature = "wasm-engine"), allow(dead_code))]
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn actr_call(
        &self,
        invocation: &InvocationContext,
        bridge: HostAbiFn,
        alias: &str,
        route: String,
        payload: Vec<u8>,
        scope: Option<&RequestScope>,
        dispatch_id: Arc<OnceLock<String>>,
    ) -> ActrResult<Vec<u8>> {
        use actr_framework::guest::dynclib_abi::HostCallRawV1;
        if scope.is_some_and(|scope| !scope.is_active()) {
            return Err(ActrError::TimedOut);
        }
        let _slot = self
            .concurrency
            .try_acquire()
            .map_err(|_| deny("egress concurrency limit"))?;
        let permission = self
            .permissions
            .actr
            .get(alias)
            .filter(|scope| scope.rpc_routes.contains(&route))
            .ok_or_else(|| deny("Actr route is outside the signed scope"))?;
        if payload.len() > MAX_REQUEST {
            return Err(deny("Actr payload exceeds its limit"));
        }
        let lock = self
            .locks
            .get(alias)
            .ok_or_else(|| deny("missing dependency lock"))?;
        let digest = lock
            .package_sha256
            .as_deref()
            .ok_or_else(|| deny("missing dependency digest"))?;
        let permit = self.policy.authorize(EgressRequest {
            invocation,
            source_package_sha256: &self.digest,
            privacy_contract_sha256: &self.contract_sha256,
            data_classes: &permission.data_classes,
            alias,
            operation: EgressOperation::Actr {
                route: &route,
                target_package_sha256: digest,
                target_actr_type: &lock.actr_type,
                contract_fingerprint: &lock.fingerprint,
            },
        })?;
        let target = permit
            .target
            .clone()
            .filter(|target| target.realm == invocation.self_id.realm)
            .ok_or_else(|| deny("Actr binding is absent or outside the source Realm"))?;
        let deadline = permit.expires_at.min(Instant::now() + MAX_DURATION);
        let deadline = scope.map_or(deadline, |scope| deadline.min(scope.deadline()));
        let call = async {
            let timeout_ms = deadline
                .saturating_duration_since(Instant::now())
                .as_millis() as i64;
            if timeout_ms == 0 {
                return Err(ActrError::TimedOut);
            }
            match bridge(HostOperation::ScopedActrCall {
                request: HostCallRawV1 {
                    target,
                    route_key: route,
                    payload,
                    timeout_ms,
                    payload_type: PayloadType::RpcReliable as i32,
                },
                deadline,
                dispatch_id: dispatch_id.clone(),
            })
            .await
            {
                HostOperationResult::Bytes(bytes) if bytes.len() <= MAX_RESPONSE => Ok(bytes),
                HostOperationResult::Bytes(_) => {
                    let _ = dispatch_id.get_or_init(|| uuid::Uuid::new_v4().to_string());
                    Err(delivery_failure(
                        &dispatch_id,
                        "Actr response was received but exceeds its limit",
                    ))
                }
                HostOperationResult::Error(ActrError::DeliveryUncertain { .. }) => {
                    let operation_id = dispatch_id
                        .get_or_init(|| uuid::Uuid::new_v4().to_string())
                        .clone();
                    Err(ActrError::DeliveryUncertain {
                        operation_id,
                        cause: "dependency reported uncertain delivery".into(),
                    })
                }
                HostOperationResult::Error(error) => Err(error),
                _ => Err(deny("Actr response failed or exceeds its limit")),
            }
        };
        run_permitted(&permit, deadline, scope, Some(dispatch_id.as_ref()), call).await
    }

    pub(crate) async fn https_request(
        &self,
        invocation: &InvocationContext,
        alias: &str,
        body: Vec<u8>,
        scope: Option<&RequestScope>,
        dispatch_id: Arc<OnceLock<String>>,
    ) -> ActrResult<Vec<u8>> {
        if self
            .permissions
            .https
            .get(alias)
            .is_some_and(|rule| rule.http_scheme() != actr_pack::egress::HttpScheme::Https)
        {
            return Err(deny("HTTPS request requires an HTTPS terminal"));
        }
        self.http_request(invocation, alias, body, scope, dispatch_id)
            .await
    }

    pub(crate) async fn http_request(
        &self,
        invocation: &InvocationContext,
        alias: &str,
        body: Vec<u8>,
        scope: Option<&RequestScope>,
        dispatch_id: Arc<OnceLock<String>>,
    ) -> ActrResult<Vec<u8>> {
        if scope.is_some_and(|scope| !scope.is_active()) {
            return Err(ActrError::TimedOut);
        }
        let _slot = self
            .concurrency
            .try_acquire()
            .map_err(|_| deny("egress concurrency limit"))?;
        let PreparedHttp {
            rule,
            permit,
            headers,
        } = self.prepare_http_request(invocation, alias, &body, HttpMode::Buffered)?;
        let deadline = permit.expires_at.min(Instant::now() + MAX_DURATION);
        let deadline = scope.map_or(deadline, |scope| deadline.min(scope.deadline()));
        run_permitted(
            &permit,
            deadline,
            scope,
            Some(dispatch_id.as_ref()),
            fixed_https(
                &rule,
                body,
                dispatch_id.as_ref(),
                headers,
                || {
                    if scope.is_some_and(|scope| !scope.is_active()) {
                        return Err(ActrError::TimedOut);
                    }
                    if permit.revocation.is_cancelled() || Instant::now() >= deadline {
                        return Err(deny("HTTPS grant inactive before send"));
                    }
                    Ok(())
                },
                #[cfg(test)]
                self.https_fixture.as_ref(),
            ),
        )
        .await
    }

    #[cfg(all(
        feature = "oci-engine",
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    pub(crate) async fn https_exchange(
        &self,
        invocation: &InvocationContext,
        alias: &str,
        input: actr_protocol::oci::HttpExchangeRequest,
        scope: &RequestScope,
    ) -> ActrResult<actr_protocol::oci::HttpExchangeResponse> {
        use reqwest::header::{CONTENT_TYPE, HeaderMap, HeaderValue};
        if input.body.len() > MAX_REQUEST || !scope.is_active() {
            return Err(deny("oversized HTTPS exchange or inactive request"));
        }
        let _slot = self
            .concurrency
            .try_acquire()
            .map_err(|_| deny("egress concurrency limit"))?;
        let (signed, binding) = self.http_rule(alias)?;
        if binding.is_some() || signed.streaming || signed.bearer {
            return Err(deny("invalid exchange terminal"));
        }
        let mut target = signed.clone();
        let mut headers = HeaderMap::new();
        let (digest, response_limit) = if signed.is_origin() {
            if !input.query.is_empty() || input.method.len() > 64 || input.content_type.len() > 256
            {
                return Err(deny("invalid origin exchange"));
            }
            let method = reqwest::Method::from_bytes(input.method.as_bytes())
                .map_err(|_| deny("invalid HTTP method"))?;
            // This transport carries HTTP messages, never proxy tunnels.
            if method == reqwest::Method::CONNECT {
                return Err(deny("HTTP tunneling is unsupported"));
            }
            target.method = method.to_string();
            target.url = signed
                .resolve_origin_url(&input.url)
                .map_err(|_| deny("request outside signed HTTPS origin"))?;
            if !input.content_type.is_empty() {
                headers.insert(
                    CONTENT_TYPE,
                    HeaderValue::from_str(&input.content_type)
                        .map_err(|_| deny("invalid request content type"))?,
                );
            }
            (None, 1024 * 1024)
        } else {
            let policy = signed
                .query_policy
                .as_ref()
                .ok_or_else(|| deny("missing signed query policy"))?;
            if signed.method != "GET"
                || !input.body.is_empty()
                || !input.url.is_empty()
                || !input.method.is_empty()
                || !input.content_type.is_empty()
            {
                return Err(deny("invalid v3 query"));
            }
            target.url = policy
                .build_url(
                    &signed.url,
                    input
                        .query
                        .iter()
                        .map(|p| (p.name.as_str(), p.value.as_str())),
                )
                .map_err(|_| deny("invalid HTTPS query"))?;
            (Some(policy.digest()), policy.max_response_bytes)
        };
        let permit = self.policy.authorize(EgressRequest {
            invocation,
            source_package_sha256: &self.digest,
            privacy_contract_sha256: &self.contract_sha256,
            data_classes: &signed.data_classes,
            alias,
            operation: EgressOperation::BoundHttp {
                query_policy_sha256: digest.as_deref(),
                url: &signed.url,
                method: &signed.method,
                bearer: false,
            },
        })?;
        let deadline = permit
            .expires_at
            .min(Instant::now() + MAX_DURATION)
            .min(scope.deadline());
        let dispatch = OnceLock::new();
        run_permitted(&permit, deadline, Some(scope), Some(&dispatch), async {
            headers.insert(
                reqwest::header::USER_AGENT,
                reqwest::header::HeaderValue::from_static("Actrium/1.0"),
            );
            headers.insert(
                reqwest::header::ACCEPT_ENCODING,
                reqwest::header::HeaderValue::from_static("identity"),
            );
            let mut reply = send_https(
                &target,
                input.body,
                true,
                |side_effects| {
                    if !scope.is_active()
                        || permit.revocation.is_cancelled()
                        || Instant::now() >= deadline
                    {
                        return Err(deny("inactive HTTPS query grant"));
                    }
                    if side_effects {
                        dispatch.get_or_init(|| uuid::Uuid::new_v4().to_string());
                    }
                    Ok(dispatch.get().cloned())
                },
                headers,
                #[cfg(test)]
                self.https_fixture.as_ref(),
            )
            .await?;
            let status = u32::from(reply.status().as_u16());
            let content_type = reply
                .headers()
                .get(reqwest::header::CONTENT_TYPE)
                .and_then(|h| h.to_str().ok())
                .filter(|s| s.len() <= 256)
                .unwrap_or_default()
                .to_owned();
            let body = if reply.status().is_success() {
                read_body(&mut reply, response_limit, &dispatch).await?
            } else {
                Vec::new()
            };
            Ok(actr_protocol::oci::HttpExchangeResponse {
                status,
                content_type,
                body,
            })
        })
        .await
    }

    pub(crate) fn http_rule(
        &self,
        alias: &str,
    ) -> ActrResult<(
        &HttpsPermission,
        Option<&actr_pack::deployment::ResolvedHttp>,
    )> {
        let rule = self
            .permissions
            .https
            .get(alias)
            .ok_or_else(|| deny("HTTPS alias is outside the signed scope"))?;
        Ok((rule, self.configured_http.get(alias)))
    }

    pub(crate) fn prepare_http_request(
        &self,
        invocation: &InvocationContext,
        alias: &str,
        body: &[u8],
        mode: HttpMode<'_>,
    ) -> ActrResult<PreparedHttp> {
        let (signed, binding) = self.http_rule(alias)?;
        if signed.query_policy.is_some() || signed.is_origin() {
            return Err(deny("dynamic terminal requires HTTPS exchange"));
        }
        let mut rule = signed.clone();
        if let Some(binding) = binding {
            // deployment::resolve already checked the signed scheme and any fixed URL.
            rule.url.clone_from(&binding.url);
        } else if rule.destination.is_some() {
            return Err(deny("HTTPS terminal has no deployment binding"));
        }
        let streaming = matches!(mode, HttpMode::Streaming { .. });
        if streaming && !rule.streaming {
            return Err(deny("HTTPS streaming alias is outside the signed scope"));
        }
        if !streaming && rule.streaming && (rule.bearer || binding.is_some()) {
            return Err(deny("HTTPS terminal requires authenticated streaming"));
        }
        if (!streaming && body.len() > MAX_REQUEST)
            || (!body.is_empty() && matches!(rule.method.as_str(), "GET" | "HEAD"))
        {
            return Err(deny("HTTPS request body violates its scope"));
        }
        if rule.json_body && serde_json::from_slice::<serde::de::IgnoredAny>(body).is_err() {
            return Err(deny("invalid JSON request body"));
        }
        let request = EgressRequest {
            invocation,
            source_package_sha256: &self.digest,
            privacy_contract_sha256: &self.contract_sha256,
            data_classes: &rule.data_classes,
            alias,
            operation: if binding.is_some() && !streaming {
                EgressOperation::BoundHttp {
                    query_policy_sha256: None,
                    url: &rule.url,
                    method: &rule.method,
                    bearer: rule.bearer,
                }
            } else {
                EgressOperation::Https {
                    url: &rule.url,
                    method: &rule.method,
                    required: rule.required,
                    streaming,
                }
            },
        };
        let permit = if streaming && binding.is_some() {
            self.policy
                .authorize_bound_stream(request, StreamBinding::for_terminal(rule.bearer))?
        } else {
            self.policy.authorize(request)?
        };
        let headers = match (mode, binding) {
            (HttpMode::Streaming { local }, None) => {
                let env = match local {
                    Some(grant) => grant.bearer_token_env.clone(),
                    None => self.policy.https_stream_bearer_env(request)?,
                };
                crate::https_stream::headers(&rule, env.as_deref())?
            }
            _ => http_headers(
                &rule,
                streaming,
                binding.and_then(|b| b.credential.as_deref()),
            )?,
        };
        Ok(PreparedHttp {
            rule,
            permit,
            headers,
        })
    }
}

pub(crate) fn http_headers(
    rule: &HttpsPermission,
    streaming: bool,
    credential: Option<&str>,
) -> ActrResult<reqwest::header::HeaderMap> {
    use reqwest::header::{ACCEPT, AUTHORIZATION, CONTENT_TYPE, HeaderMap, HeaderValue};
    if rule.bearer != credential.is_some() {
        return Err(deny(
            "HTTPS credential binding does not match the signed terminal",
        ));
    }
    let mut headers = HeaderMap::new();
    if streaming {
        headers.insert(ACCEPT, HeaderValue::from_static("text/event-stream"));
    }
    if streaming || rule.json_body {
        headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    }
    if let Some(token) = credential {
        if rule.http_scheme() != actr_pack::egress::HttpScheme::Https {
            return Err(deny("HTTP terminals cannot carry credentials"));
        }
        if token.is_empty() || token.bytes().any(|byte| byte.is_ascii_whitespace()) {
            return Err(deny("HTTPS bearer credential is invalid"));
        }
        let mut value = HeaderValue::from_str(&format!("Bearer {token}"))
            .map_err(|_| deny("HTTPS bearer credential is invalid"))?;
        value.set_sensitive(true);
        headers.insert(AUTHORIZATION, value);
    }
    Ok(headers)
}

pub(crate) async fn run_permitted<T>(
    permit: &EgressPermit,
    deadline: Instant,
    scope: Option<&RequestScope>,
    dispatch_id: Option<&OnceLock<String>>,
    operation: impl std::future::Future<Output = ActrResult<T>>,
) -> ActrResult<T> {
    let inactive = |cause: &str| match dispatch_id.and_then(OnceLock::get) {
        Some(operation_id) => ActrError::DeliveryUncertain {
            operation_id: operation_id.clone(),
            cause: cause.to_owned(),
        },
        None if scope.is_some_and(|scope| !scope.is_active()) => ActrError::TimedOut,
        None => deny(cause),
    };
    if Instant::now() >= deadline {
        return Err(inactive("egress grant expired or timed out"));
    }
    tokio::select! {
        biased;
        _ = RequestScope::wait_cancelled(scope) => Err(inactive("request scope cancelled")),
        _ = permit.revocation.cancelled() => Err(inactive("egress grant revoked")),
        _ = crate::timer::sleep_until(crate::timer::ids::WASM_EGRESS_DEADLINE, deadline) => {
            Err(inactive("egress grant expired or timed out"))
        },
        result = operation => {
            if scope.is_some_and(|scope| !scope.is_active())
                || permit.revocation.is_cancelled()
                || Instant::now() >= deadline
            {
                Err(inactive("egress result belongs to an inactive grant"))
            } else {
                result
            }
        }
    }
}

#[cfg(test)]
pub(crate) struct HttpsFixture {
    pub(crate) address: std::net::SocketAddr,
    pub(crate) root: reqwest::Certificate,
}

async fn fixed_https(
    rule: &HttpsPermission,
    body: Vec<u8>,
    dispatch_id: &OnceLock<String>,
    headers: reqwest::header::HeaderMap,
    check_before_send: impl FnOnce() -> ActrResult<()>,
    #[cfg(test)] fixture: Option<&HttpsFixture>,
) -> ActrResult<Vec<u8>> {
    let mut response = send_https(
        rule,
        body,
        false,
        |may_have_side_effects| {
            check_before_send()?;
            if may_have_side_effects {
                dispatch_id.get_or_init(|| uuid::Uuid::new_v4().to_string());
            }
            Ok(dispatch_id.get().cloned())
        },
        headers,
        #[cfg(test)]
        fixture,
    )
    .await?;
    read_body(&mut response, MAX_RESPONSE, dispatch_id).await
}

async fn read_body(
    response: &mut reqwest::Response,
    limit: usize,
    dispatch_id: &OnceLock<String>,
) -> ActrResult<Vec<u8>> {
    if response
        .content_length()
        .is_some_and(|size| size > limit as u64)
    {
        return Err(delivery_failure(
            dispatch_id,
            "HTTPS response exceeds its limit",
        ));
    }
    let mut bytes = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|_| delivery_failure(dispatch_id, "HTTPS response read failed"))?
    {
        if chunk.len() > limit - bytes.len() {
            return Err(delivery_failure(
                dispatch_id,
                "HTTPS response exceeds its limit",
            ));
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok(bytes)
}

pub(crate) async fn send_https(
    rule: &HttpsPermission,
    body: Vec<u8>,
    return_http_status: bool,
    prepare_dispatch: impl FnOnce(bool) -> ActrResult<Option<String>>,
    headers: reqwest::header::HeaderMap,
    #[cfg(test)] fixture: Option<&HttpsFixture>,
) -> ActrResult<reqwest::Response> {
    let url = url::Url::parse(&rule.url).map_err(|_| deny("invalid signed HTTPS URL"))?;
    let Some(url::Host::Domain(domain)) = url.host() else {
        return Err(deny("HTTPS requires a DNS host"));
    };
    let scheme = rule.http_scheme();
    if url.scheme() != scheme.as_str()
        || (scheme == actr_pack::egress::HttpScheme::Http && (rule.bearer || !headers.is_empty()))
    {
        return Err(deny("request violates its authorized HTTP scheme"));
    }
    let port = url
        .port_or_known_default()
        .ok_or_else(|| deny("HTTPS has no port"))?;
    #[cfg(not(test))]
    let test_address = None::<std::net::SocketAddr>;
    #[cfg(test)]
    let mut test_address = None::<std::net::SocketAddr>;
    #[cfg(test)]
    if let Some(fixture) = fixture {
        if domain != "localhost" || port != fixture.address.port() {
            return Err(deny("HTTPS target is outside its configured fixture"));
        }
        test_address = Some(fixture.address);
    }
    if port != scheme.port() && test_address.is_none() {
        return Err(deny("request violates its authorized HTTP port"));
    }
    let addresses: Vec<_> = match test_address {
        Some(address) => vec![address],
        None => tokio::net::lookup_host((domain, port))
            .await
            .map_err(|_| deny("HTTPS name lookup failed"))?
            .collect(),
    };
    if addresses.is_empty()
        || addresses.iter().any(|address| {
            Some(*address) != test_address && actr_protocol::uri::is_forbidden_address(address.ip())
        })
    {
        return Err(deny(
            "HTTPS target address is outside the public network policy",
        ));
    }
    let builder = reqwest::Client::builder()
        .https_only(scheme == actr_pack::egress::HttpScheme::Https)
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .resolve_to_addrs(domain, &addresses);
    #[cfg(test)]
    let builder = if let Some(fixture) = fixture {
        builder.add_root_certificate(fixture.root.clone())
    } else {
        builder
    };
    let client = builder
        .build()
        .map_err(|_| deny("HTTPS client construction failed"))?;
    let method = reqwest::Method::from_bytes(rule.method.as_bytes())
        .map_err(|_| deny("invalid signed method"))?;
    let request = client.request(method, url).headers(headers);
    let request = if body.is_empty() {
        request
    } else {
        request.body(body)
    };
    let dispatch_id =
        prepare_dispatch(!matches!(rule.method.as_str(), "GET" | "HEAD" | "OPTIONS"))?;
    let response = request.send().await.map_err(|error| {
        if error.is_connect() || error.is_builder() {
            deny("HTTPS request failed before sending")
        } else {
            https_delivery_failure(dispatch_id.as_deref(), "HTTPS request failed")
        }
    })?;
    if !return_http_status && !response.status().is_success() {
        return Err(https_delivery_failure(
            dispatch_id.as_deref(),
            "HTTPS returned a non-success response",
        ));
    }
    Ok(response)
}

fn delivery_failure(dispatch_id: &OnceLock<String>, cause: &str) -> ActrError {
    https_delivery_failure(dispatch_id.get().map(String::as_str), cause)
}

fn https_delivery_failure(dispatch_id: Option<&str>, cause: &str) -> ActrError {
    match dispatch_id {
        Some(operation_id) => ActrError::DeliveryUncertain {
            operation_id: operation_id.to_owned(),
            cause: cause.to_owned(),
        },
        None => deny(cause),
    }
}

pub(crate) fn deny(reason: &str) -> ActrError {
    ActrError::PermissionDenied(reason.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[test]
    fn managed_https_stream_requires_an_exact_grant() {
        use actr_protocol::managed_egress::{ManagedActrEgress, ManagedHttpsStream};

        let source_digest = "aa".repeat(32);
        let mut policy = ManagedActrEgress {
            realm: "test@example.org".into(),
            source_sha256: source_digest.clone(),
            dependencies: BTreeMap::new(),
            public_https: BTreeMap::new(),
            http_terminals: BTreeMap::new(),
            streaming_https: BTreeMap::from([(
                "model".into(),
                ManagedHttpsStream {
                    url: "https://model.example.org/v1/responses".into(),
                    method: "POST".into(),
                    data_classes: vec!["private".into()],
                    bearer_token_env: None,
                    stream_binding: None,
                },
            )]),
        };
        let invocation = InvocationContext {
            self_id: ActrId {
                realm: "test@example.org".into(),
                serial_number: 1,
            },
            caller_id: Some(ActrId {
                realm: "test@example.org".into(),
                serial_number: 2,
            }),
            request_id: "request".into(),
        };
        let classes = vec!["private".to_string()];
        let request = EgressRequest {
            invocation: &invocation,
            source_package_sha256: &source_digest,
            privacy_contract_sha256: "contract",
            data_classes: &classes,
            alias: "model",
            operation: EgressOperation::Https {
                url: "https://model.example.org/v1/responses",
                method: "POST",
                required: true,
                streaming: true,
            },
        };
        assert!(policy.authorize(request).is_ok());
        assert_eq!(policy.https_stream_bearer_env(request).unwrap(), None);
        policy
            .streaming_https
            .get_mut("model")
            .unwrap()
            .bearer_token_env = Some("MODEL_API_KEY".into());
        assert_eq!(
            policy.https_stream_bearer_env(request).unwrap().as_deref(),
            Some("MODEL_API_KEY")
        );
        assert!(
            policy
                .authorize(EgressRequest {
                    alias: "other",
                    ..request
                })
                .is_err()
        );
        assert!(
            policy
                .authorize(EgressRequest {
                    source_package_sha256: "different",
                    ..request
                })
                .is_err()
        );
        assert!(
            policy
                .authorize(EgressRequest {
                    operation: EgressOperation::Https {
                        url: "https://model.example.org/other",
                        method: "POST",
                        required: true,
                        streaming: true,
                    },
                    ..request
                })
                .is_err()
        );
        let other_classes = vec!["secret".to_string()];
        assert!(
            policy
                .authorize(EgressRequest {
                    data_classes: &other_classes,
                    ..request
                })
                .is_err()
        );

        let source = StreamBinding::UrlAndBearer;
        assert!(policy.authorize_bound_stream(request, source).is_err());
        policy
            .streaming_https
            .get_mut("model")
            .unwrap()
            .stream_binding = Some(source);
        // A binding and an environment variable are mutually exclusive.
        assert!(policy.authorize_bound_stream(request, source).is_err());
        policy
            .streaming_https
            .get_mut("model")
            .unwrap()
            .bearer_token_env = None;
        assert!(policy.authorize(request).is_err());
        assert!(
            policy
                .authorize_bound_stream(request, StreamBinding::UrlOnly)
                .is_err()
        );
        assert!(
            policy
                .authorize_bound_stream(
                    EgressRequest {
                        source_package_sha256: "wrong-instance",
                        ..request
                    },
                    source
                )
                .is_err()
        );
        let permit = policy.authorize_bound_stream(request, source).unwrap();
        assert!(permit.expires_at > Instant::now() + MAX_DURATION);

        let mut rule = HttpsPermission {
            json_body: false,
            query_policy: None,
            url: "https://model.example.org/v1/responses".into(),
            destination: None,
            scheme: None,
            method: "POST".into(),
            required: true,
            data_classes: classes,
            streaming: true,
            bearer: false,
        };
        assert!(crate::https_stream::headers(&rule, None).is_ok());
        rule.bearer = true;
        assert!(crate::https_stream::headers(&rule, None).is_err());
    }

    struct TestPolicy {
        target: ActrId,
        revocation: CancellationToken,
        permit_ttl: Duration,
    }

    impl EgressPolicy for TestPolicy {
        fn authorize(&self, request: EgressRequest<'_>) -> ActrResult<EgressPermit> {
            match request.operation {
                EgressOperation::Actr {
                    target_package_sha256,
                    ..
                } if request.invocation.request_id == "approved"
                    && target_package_sha256 == "aa".repeat(32)
                    && request.privacy_contract_sha256 == "cc".repeat(32)
                    && request.data_classes == ["private"] => {}
                _ => return Err(deny("test policy denied")),
            }
            Ok(EgressPermit {
                expires_at: Instant::now() + self.permit_ttl,
                revocation: self.revocation.clone(),
                target: Some(self.target.clone()),
            })
        }

        fn authorize_inbound(
            &self,
            invocation: &InvocationContext,
            _: &str,
            _: &str,
            _: &str,
        ) -> ActrResult<()> {
            if invocation.request_id == "approved" {
                Ok(())
            } else {
                Err(deny("test policy denied inbound"))
            }
        }
    }

    #[test]
    fn managed_terminal_requires_an_exact_instance_grant() {
        use actr_protocol::managed_egress::{ManagedActrEgress, ManagedHttpTerminal};
        let invocation = InvocationContext {
            self_id: ActrId::default(),
            caller_id: None,
            request_id: "request".into(),
        };
        let mut policy = ManagedActrEgress {
            realm: invocation.self_id.realm.to_string(),
            source_sha256: "package".into(),
            dependencies: Default::default(),
            public_https: Default::default(),
            streaming_https: Default::default(),
            http_terminals: BTreeMap::from([(
                "model".into(),
                ManagedHttpTerminal {
                    query_policy_sha256: None,
                    url: "https://model.example.com/v1".into(),
                    method: "POST".into(),
                    data_classes: vec!["public".into()],
                    bearer: true,
                },
            )]),
        };
        let data_classes = ["public".to_owned()];
        let request = |alias, url, bearer| EgressRequest {
            invocation: &invocation,
            source_package_sha256: "package",
            privacy_contract_sha256: "privacy",
            data_classes: &data_classes,
            alias,
            operation: EgressOperation::BoundHttp {
                query_policy_sha256: None,
                url,
                method: "POST",
                bearer,
            },
        };
        assert!(
            policy
                .authorize(request("model", "https://model.example.com/v1", true))
                .is_ok()
        );
        assert!(
            policy
                .authorize(request("model", "http://model.example.com/v1", true))
                .is_err()
        );
        assert!(
            policy
                .authorize(request("model", "https://model.example.com/v1", false))
                .is_err()
        );
        assert!(
            policy
                .authorize(request("unknown", "https://model.example.com/v1", true))
                .is_err()
        );

        let url = "https://model.example.com/v1";
        let fixed = |alias, url, method| EgressRequest {
            operation: EgressOperation::Https {
                url,
                method,
                required: true,
                streaming: false,
            },
            ..request(alias, url, false)
        };
        let post = fixed("model", url, "POST");
        assert!(policy.authorize(post).is_err());
        policy.http_terminals.get_mut("model").unwrap().bearer = false;
        assert!(policy.authorize(post).is_ok());
        assert!(policy.authorize(fixed("unknown", url, "POST")).is_err());
        assert!(policy.authorize(fixed("model", url, "GET")).is_err());
        assert!(
            policy
                .authorize(fixed("model", "https://model.example.com/v2", "POST"))
                .is_err()
        );
        assert!(
            policy
                .authorize(EgressRequest {
                    data_classes: &["private".into()],
                    ..post
                })
                .is_err()
        );
        let query = |digest| EgressRequest {
            operation: EgressOperation::BoundHttp {
                url,
                method: "GET",
                bearer: false,
                query_policy_sha256: digest,
            },
            ..post
        };
        let grant = policy.http_terminals.get_mut("model").unwrap();
        grant.method = "GET".into();
        assert!(policy.authorize(query(Some("signed"))).is_err());
        policy
            .http_terminals
            .get_mut("model")
            .unwrap()
            .query_policy_sha256 = Some("signed".into());
        assert!(policy.authorize(query(Some("signed"))).is_ok());
        assert!(policy.authorize(query(Some("different"))).is_err());
        assert!(policy.authorize(query(None)).is_err());
        assert!(policy.authorize(fixed("model", url, "GET")).is_err());

        policy.http_terminals.clear();
        policy.public_https.insert("model".into(), url.into());
        assert!(policy.authorize(post).is_err());
        assert!(policy.authorize(fixed("model", url, "GET")).is_ok());
    }

    #[test]
    fn buffered_bindings_keep_their_own_headers_and_permissions() {
        use actr_pack::deployment::ResolvedHttp;
        use actr_pack::egress::{DestinationMode, HttpScheme};
        use actr_protocol::managed_egress::ManagedHttpTerminal;
        let invocation = InvocationContext {
            self_id: ActrId::default(),
            caller_id: None,
            request_id: "request".into(),
        };
        for (scheme, key) in [
            (HttpScheme::Http, None),
            (HttpScheme::Https, Some("fixture")),
        ] {
            let url = format!("{}://model.example.org/send", scheme.as_str());
            let bearer = key.is_some();
            let rule = HttpsPermission {
                json_body: false,
                query_policy: None,
                destination: Some(DestinationMode::Deployment),
                scheme: Some(scheme),
                url: String::new(),
                method: "POST".into(),
                required: true,
                data_classes: vec!["public".into()],
                streaming: false,
                bearer,
            };
            let policy = ManagedActrEgress {
                realm: invocation.self_id.realm.to_string(),
                source_sha256: "package".into(),
                dependencies: Default::default(),
                public_https: Default::default(),
                streaming_https: Default::default(),
                http_terminals: BTreeMap::from([(
                    "model".into(),
                    ManagedHttpTerminal {
                        query_policy_sha256: None,
                        url: url.clone(),
                        method: rule.method.clone(),
                        data_classes: rule.data_classes.clone(),
                        bearer,
                    },
                )]),
            };
            let contract = PackagePrivacyContract {
                sha256: "privacy".into(),
                egress: EgressPermissions {
                    https: BTreeMap::from([("model".into(), rule)]),
                    ..Default::default()
                },
                dependency_digests: BTreeMap::new(),
            };
            let mut broker = EgressBroker::new(Arc::new(policy), "package".into(), contract, None)
                .with_http(BTreeMap::from([(
                    "model".into(),
                    ResolvedHttp {
                        url: url.clone(),
                        credential: key.map(str::to_owned),
                    },
                )]));
            let prepared = broker
                .prepare_http_request(&invocation, "model", b"body", HttpMode::Buffered)
                .unwrap();
            assert_eq!(prepared.rule.url, url);
            assert!(prepared.permit.expires_at <= Instant::now() + MAX_DURATION);
            assert_eq!(prepared.headers.len(), usize::from(bearer));
            if bearer {
                let header = &prepared.headers[reqwest::header::AUTHORIZATION];
                assert!(header.is_sensitive());
                assert_eq!(header, "Bearer fixture");
                broker.permissions.https.get_mut("model").unwrap().json_body = true;
                let prepared = broker
                    .prepare_http_request(
                        &invocation,
                        "model",
                        br#"{"query":"test"}"#,
                        HttpMode::Buffered,
                    )
                    .unwrap();
                assert_eq!(
                    prepared.headers[reqwest::header::CONTENT_TYPE],
                    "application/json"
                );
                assert!(prepared.headers[reqwest::header::AUTHORIZATION].is_sensitive());
                assert!(!prepared.headers.contains_key(reqwest::header::ACCEPT));
                assert!(
                    broker
                        .prepare_http_request(&invocation, "model", b"bad", HttpMode::Buffered)
                        .is_err()
                );
                broker.permissions.https.get_mut("model").unwrap().json_body = false;
                broker.permissions.https.get_mut("model").unwrap().streaming = true;
                assert!(
                    broker
                        .prepare_http_request(
                            &invocation,
                            "model",
                            &[],
                            HttpMode::Streaming { local: None }
                        )
                        .is_err()
                );
            }
        }
    }

    #[tokio::test]
    async fn bearer_terminal_cannot_use_unary_https() {
        let contract = PackagePrivacyContract {
            sha256: "cc".repeat(32),
            egress: EgressPermissions {
                https: BTreeMap::from([(
                    "events".into(),
                    HttpsPermission {
                        json_body: false,
                        query_policy: None,
                        destination: None,
                        scheme: None,
                        url: "https://example.org/events".into(),
                        method: "POST".into(),
                        required: false,
                        data_classes: vec!["public".into()],
                        streaming: true,
                        bearer: true,
                    },
                )]),
                ..Default::default()
            },
            dependency_digests: BTreeMap::new(),
        };
        let broker = EgressBroker::new(
            Arc::new(TestPolicy {
                target: ActrId::default(),
                revocation: CancellationToken::new(),
                permit_ttl: Duration::from_secs(5),
            }),
            "bb".repeat(32),
            contract,
            None,
        );
        let invocation = InvocationContext {
            self_id: ActrId::default(),
            caller_id: None,
            request_id: "approved".into(),
        };
        let result = broker
            .https_request(
                &invocation,
                "events",
                vec![42],
                None,
                Arc::new(OnceLock::new()),
            )
            .await;
        assert!(matches!(
            result,
            Err(ActrError::PermissionDenied(message))
                if message == "HTTPS terminal requires authenticated streaming"
        ));
    }

    #[tokio::test]
    async fn scoped_route_and_revocation_guard_the_host_bridge() {
        let route = "notes.Index.GetTask";
        let contract = PackagePrivacyContract {
            sha256: "cc".repeat(32),
            egress: EgressPermissions {
                actr: BTreeMap::from([(
                    "index".into(),
                    actr_pack::egress::ActrPermission {
                        rpc_routes: vec![route.into()],
                        data_classes: vec!["private".into()],
                        target_actr_type: "notes.example/Index@1.0.0".into(),
                    },
                )]),
                ..Default::default()
            },
            dependency_digests: BTreeMap::new(),
        };
        let lock: actr_config::lock::LockFile = format!(
            r#"
[metadata]
version = 2
generated_at = "2026-11-19T00:00:00Z"
[[dependency]]
name = "index"
alias = "index"
actr_type = "notes.example/Index@1.0.0"
fingerprint = "service_semantic:fixture"
package-sha256 = "{}"
cached_at = "2026-11-19T00:00:00Z"
files = []
"#,
            "aa".repeat(32)
        )
        .parse()
        .unwrap();
        let target = ActrId {
            realm: "test@notes.example".into(),
            serial_number: 2,
        };
        let mut invocation = InvocationContext {
            self_id: ActrId {
                serial_number: 1,
                ..target.clone()
            },
            caller_id: None,
            request_id: "denied".into(),
        };
        let revocation = CancellationToken::new();
        let policy = Arc::new(TestPolicy {
            target: target.clone(),
            revocation: revocation.clone(),
            permit_ttl: Duration::from_secs(5),
        });
        let broker = EgressBroker::new(policy, "bb".repeat(32), contract, Some(&lock));
        let count = Arc::new(AtomicUsize::new(0));
        let scope = RequestScope::root_at(Instant::now() + Duration::from_secs(2));
        let scope_deadline = scope.deadline();
        let bridge: HostAbiFn = {
            let count = count.clone();
            Arc::new(move |operation| {
                let count = count.clone();
                let target = target.clone();
                Box::pin(async move {
                    let HostOperation::ScopedActrCall {
                        request, deadline, ..
                    } = operation
                    else {
                        panic!("unexpected bridge operation");
                    };
                    assert_eq!(request.target, target);
                    assert_eq!(request.route_key, route);
                    assert_eq!(deadline, scope_deadline);
                    count.fetch_add(1, Ordering::Relaxed);
                    HostOperationResult::Bytes(vec![42])
                })
            })
        };
        assert!(
            broker
                .actr_call(
                    &invocation,
                    bridge.clone(),
                    "index",
                    route.into(),
                    vec![],
                    Some(&scope),
                    Arc::new(OnceLock::new()),
                )
                .await
                .is_err()
        );
        invocation.request_id = "approved".into();
        assert!(
            broker
                .actr_call(
                    &invocation,
                    bridge.clone(),
                    "index",
                    "notes.Index.Forbidden".into(),
                    vec![],
                    Some(&scope),
                    Arc::new(OnceLock::new()),
                )
                .await
                .is_err()
        );
        assert_eq!(
            broker
                .actr_call(
                    &invocation,
                    bridge.clone(),
                    "index",
                    route.into(),
                    vec![],
                    Some(&scope),
                    Arc::new(OnceLock::new()),
                )
                .await
                .unwrap(),
            vec![42]
        );
        let oversized_bridge: HostAbiFn = Arc::new(|operation| {
            Box::pin(async move {
                let HostOperation::ScopedActrCall { dispatch_id, .. } = operation else {
                    panic!("unexpected bridge operation");
                };
                dispatch_id.set("oversized-response".into()).unwrap();
                HostOperationResult::Bytes(vec![0; MAX_RESPONSE + 1])
            })
        });
        let error = broker
            .actr_call(
                &invocation,
                oversized_bridge,
                "index",
                route.into(),
                vec![],
                Some(&scope),
                Arc::new(OnceLock::new()),
            )
            .await
            .unwrap_err();
        assert!(
            matches!(error, ActrError::DeliveryUncertain { operation_id, .. } if operation_id == "oversized-response")
        );
        let nested_bridge: HostAbiFn = Arc::new(|operation| {
            Box::pin(async move {
                let HostOperation::ScopedActrCall { dispatch_id, .. } = operation else {
                    panic!("unexpected bridge operation");
                };
                dispatch_id.set("local-request".into()).unwrap();
                HostOperationResult::Error(ActrError::DeliveryUncertain {
                    operation_id: "downstream-request".into(),
                    cause: "downstream uncertainty".into(),
                })
            })
        });
        let error = broker
            .actr_call(
                &invocation,
                nested_bridge,
                "index",
                route.into(),
                vec![],
                Some(&scope),
                Arc::new(OnceLock::new()),
            )
            .await
            .unwrap_err();
        assert!(
            matches!(error, ActrError::DeliveryUncertain { operation_id, .. } if operation_id == "local-request")
        );
        let dispatched_bridge: HostAbiFn = Arc::new(move |operation| {
            let revocation = revocation.clone();
            Box::pin(async move {
                let HostOperation::ScopedActrCall { dispatch_id, .. } = operation else {
                    panic!("unexpected bridge operation");
                };
                dispatch_id.set("sent-request".into()).unwrap();
                revocation.cancel();
                std::future::pending().await
            })
        });
        let error = broker
            .actr_call(
                &invocation,
                dispatched_bridge,
                "index",
                route.into(),
                vec![],
                None,
                Arc::new(OnceLock::new()),
            )
            .await
            .unwrap_err();
        assert!(matches!(
            error,
            ActrError::DeliveryUncertain { operation_id, .. } if operation_id == "sent-request"
        ));
        assert!(
            broker
                .actr_call(
                    &invocation,
                    bridge,
                    "index",
                    route.into(),
                    vec![],
                    None,
                    Arc::new(OnceLock::new())
                )
                .await
                .is_err()
        );
        assert_eq!(count.load(Ordering::Relaxed), 1);
    }

    #[cfg(actr_wasm_fixture_available)]
    #[tokio::test]
    async fn completed_uncertainty_survives_outer_wasm_timeout() {
        use actr_protocol::prost::Message;
        let route = "notes.Index.GetTask";
        let target = ActrId {
            realm: "test@notes.example".into(),
            serial_number: 2,
        };
        let revocation = CancellationToken::new();
        let policy = Arc::new(TestPolicy {
            target: target.clone(),
            revocation: revocation.clone(),
            permit_ttl: Duration::from_millis(250),
        });
        let contract = PackagePrivacyContract {
            sha256: "cc".repeat(32),
            egress: EgressPermissions {
                actr: BTreeMap::from([(
                    "index".into(),
                    actr_pack::egress::ActrPermission {
                        rpc_routes: vec![route.into()],
                        data_classes: vec!["private".into()],
                        target_actr_type: "notes.example/Index@1.0.0".into(),
                    },
                )]),
                ..Default::default()
            },
            dependency_digests: BTreeMap::new(),
        };
        let lock: actr_config::LockFile = format!(
            r#"
[metadata]
version = 2
generated_at = "2026-11-19T00:00:00Z"
[[dependency]]
name = "index"
alias = "index"
actr_type = "notes.example/Index@1.0.0"
fingerprint = "service_semantic:fixture"
package-sha256 = "{}"
cached_at = "2026-11-19T00:00:00Z"
files = []
"#,
            "aa".repeat(32)
        )
        .parse()
        .unwrap();
        let limits = crate::config::WasmRuntimeLimits {
            invocation_timeout: Duration::from_secs(2),
            fuel_per_invocation: 100_000_000,
            fuel_async_yield_interval: Some(1_000_000),
            ..Default::default()
        };
        let host = crate::wasm::WasmHost::compile_with_limits(
            include_bytes!(env!("ACTR_WASM_FIXTURE")),
            &limits,
        )
        .unwrap();
        let mut workload = host
            .instantiate_scoped(
                None,
                Some(Arc::new(EgressBroker::new(
                    policy,
                    "bb".repeat(32),
                    contract,
                    Some(&lock),
                ))),
            )
            .await
            .unwrap();
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let calls_for_bridge = calls.clone();
        let bridge: HostAbiFn = Arc::new(move |operation| {
            let calls = calls_for_bridge.clone();
            Box::pin(async move {
                calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let HostOperation::ScopedActrCall { dispatch_id, .. } = operation else {
                    panic!("unexpected operation")
                };
                dispatch_id.set("completed-before-timeout".into()).unwrap();
                std::future::pending().await
            })
        });
        let request = actr_protocol::RpcEnvelope {
            route_key: "test/scoped-expire".into(),
            request_id: "approved".into(),
            ..Default::default()
        }
        .encode_to_vec();
        let invocation = InvocationContext {
            self_id: ActrId {
                serial_number: 1,
                ..target
            },
            caller_id: None,
            request_id: "approved".into(),
        };
        let lifecycle = InvocationContext {
            request_id: "test:start".into(),
            ..invocation.clone()
        };
        let lifecycle_bridge: HostAbiFn =
            Arc::new(|_| Box::pin(async { HostOperationResult::Done }));
        workload
            .call_on_start(lifecycle.clone(), &lifecycle_bridge)
            .await
            .unwrap();
        workload
            .call_on_ready(lifecycle, &lifecycle_bridge)
            .await
            .unwrap();
        let scope = RequestScope::root_at(Instant::now() + Duration::from_secs(10));
        let error = workload
            .handle_with_reply(
                &request,
                invocation.clone(),
                &bridge,
                None,
                true,
                None,
                None,
                Some(scope),
            )
            .await
            .unwrap_err();
        assert!(
            matches!(error, crate::wasm::WasmError::DispatchFailed(ActrError::DeliveryUncertain { operation_id, .. }) if operation_id == "completed-before-timeout")
        );
        let next = actr_protocol::RpcEnvelope {
            route_key: "test/stateful".into(),
            request_id: "approved".into(),
            ..Default::default()
        }
        .encode_to_vec();
        let result = workload.handle(&next, invocation, &bridge).await.unwrap();
        assert_eq!(result, 0u32.to_le_bytes());
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 1);
    }
}

#[cfg(all(test, feature = "wasm-engine"))]
mod notebook_test;

#[cfg(all(test, feature = "wasm-engine", actr_wasm_fixture_available))]
mod wasm_https_stream_tests;
