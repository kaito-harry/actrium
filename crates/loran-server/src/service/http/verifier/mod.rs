//! Realm-scoped HTTPS endpoints for Actr evidence and signed prechecks.
use actr_protocol::{
    AIdCredential, ActrId, ActrType, IdentityClaims,
    app_profile::AppProfile,
    prost::Message,
    verifier::{self as wire, *},
};
use axum::{
    Json, Router,
    body::Bytes,
    extract::{DefaultBodyLimit, State},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
    routing::post,
};
use issuer::app_profile::AppProfiles;
use loran_packages::PackageDistributor;
use nonce_auth::{NonceError, storage::NonceStorage};
use platform::{
    aid::credential::AIdCredentialValidator,
    config::verifier::RealmPolicyLookup,
    realm::VerifierPolicyBinding,
    storage::{db::get_database, nonce::SqliteNonceStorage},
};
use sqlx::{SqliteConnection, SqlitePool};
use std::{path::Path, sync::Arc, time::Duration};

#[cfg(feature = "compute-verifier")]
pub mod attestation;
mod package;
mod query;
mod state;

struct Verifier {
    profiles: Arc<AppProfiles>,
    policies: Arc<platform::config::verifier::VerifierPolicies>,
    pool: SqlitePool,
    nonces: SqliteNonceStorage,
    packages: Option<PackageDistributor>,
}

#[derive(Clone, Copy, Debug)]
enum Error {
    Unauthenticated,
    Forbidden,
    Invalid,
    Missing,
    Changed,
    Pending,
    Expired,
    Policy,
    NotConfigured,
    Trust,
    Unavailable,
}

type Result<T> = std::result::Result<T, Error>;

impl Error {
    fn code(self) -> &'static str {
        match self {
            Self::Unauthenticated => "UNAUTHENTICATED",
            Self::Forbidden => "PERMISSION_DENIED",
            Self::Invalid => "EVIDENCE_INVALID",
            Self::Missing => "EVIDENCE_UNAVAILABLE",
            Self::Changed => "STATE_CHANGED",
            Self::Pending => "ASSURANCE_PENDING",
            Self::Expired => "ASSURANCE_EXPIRED",
            Self::Policy => "POLICY_UNSUPPORTED",
            Self::NotConfigured => "VERIFIER_NOT_CONFIGURED",
            Self::Trust => "VERIFIER_TRUST_INVALID",
            Self::Unavailable => "VERIFIER_UNAVAILABLE",
        }
    }
}

fn unavailable(error: impl std::fmt::Display) -> Error {
    platform::recording::warn!("Verifier request could not complete: {error}");
    Error::Unavailable
}

impl From<sqlx::Error> for Error {
    fn from(error: sqlx::Error) -> Self {
        unavailable(error)
    }
}

impl IntoResponse for Error {
    fn into_response(self) -> Response {
        let status = match self {
            Self::Unauthenticated => StatusCode::UNAUTHORIZED,
            Self::Forbidden => StatusCode::FORBIDDEN,
            Self::Invalid => StatusCode::BAD_REQUEST,
            Self::Missing => StatusCode::NOT_FOUND,
            Self::Expired => StatusCode::GONE,
            Self::Unavailable => StatusCode::SERVICE_UNAVAILABLE,
            _ => StatusCode::CONFLICT,
        };
        (
            status,
            [(header::CACHE_CONTROL, "no-store")],
            Json(serde_json::json!({"code": self.code()})),
        )
            .into_response()
    }
}

fn protobuf(message: impl Message) -> Response {
    (
        [
            (header::CONTENT_TYPE, wire::CONTENT_TYPE),
            (header::CACHE_CONTROL, "no-store"),
        ],
        message.encode_to_vec(),
    )
        .into_response()
}

pub(super) async fn router(
    profiles: Arc<AppProfiles>,
    packages: Option<PackageDistributor>,
    sqlite_path: &Path,
) -> anyhow::Result<Router> {
    let Some(policies) = profiles.verifier().cloned() else {
        return Ok(Router::new());
    };
    let pool = get_database().get_pool().clone();
    state::init(&pool).await?;
    let state = Arc::new(Verifier {
        profiles,
        policies,
        pool,
        packages,
        nonces: SqliteNonceStorage::new_async(sqlite_path).await?,
    });
    platform::recording::info!("Adding HTTPS Verifier routes at {VERIFIER_PATH}");
    Ok(Router::new().nest(
        VERIFIER_PATH,
        Router::new()
            .route(STATE_PATH, post(submit))
            .route(APPLICATION_PATH, post(application))
            .route(ASSURANCE_PATH, post(assurance))
            .layer(DefaultBodyLimit::max(MAX_BODY_BYTES))
            .with_state(state),
    ))
}

async fn submit(
    State(server): State<Arc<Verifier>>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response> {
    let (caller, request): (_, SubmitActrStateEvidenceRequest) =
        server.authenticate(&headers, &body, STATE_PATH).await?;
    Ok(protobuf(state::submit(&server, caller, request).await?))
}

async fn application(
    State(server): State<Arc<Verifier>>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response> {
    let (caller, request): (_, GetApplicationAssuranceRequest) = server
        .authenticate(&headers, &body, APPLICATION_PATH)
        .await?;
    Ok(protobuf(
        query::application(&server, caller, request).await?,
    ))
}

async fn assurance(
    State(server): State<Arc<Verifier>>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response> {
    let (caller, request): (_, GetActrAssuranceRequest) =
        server.authenticate(&headers, &body, ASSURANCE_PATH).await?;
    Ok(protobuf(query::actr(&server, caller, request).await?))
}

struct Caller {
    id: ActrId,
    claims: IdentityClaims,
    public_key: [u8; 32],
}

struct Context {
    profile: AppProfile,
    config: RealmVerifier,
    config_digest: [u8; 32],
    policy: Arc<LoadedPolicy>,
    owner: bool,
}

impl Verifier {
    async fn authenticate<M: Message + Default>(
        &self,
        headers: &HeaderMap,
        body: &[u8],
        path: &str,
    ) -> Result<(Caller, M)> {
        if headers
            .get(header::CONTENT_TYPE)
            .and_then(|h| h.to_str().ok())
            != Some(wire::CONTENT_TYPE)
        {
            return Err(Error::Invalid);
        }
        let request = VerifierHttpsRequest::decode(body).map_err(|_| Error::Unauthenticated)?;
        let credential = AIdCredential::decode(request.actr_credential.clone())
            .map_err(|_| Error::Unauthenticated)?;
        let hint = IdentityClaims::decode(credential.claims.clone())
            .map_err(|_| Error::Unauthenticated)?;
        let id = canonical_actr_id(&hint.actr_id).map_err(|_| Error::Unauthenticated)?;
        let (claims, _) = AIdCredentialValidator::check(
            &credential,
            &id.realm,
            self.profiles.provider_id(),
            "actr.signaling",
        )
        .await
        .map_err(|_| Error::Unauthenticated)?;
        let public_key: [u8; 32] = claims
            .actr_public_key
            .as_deref()
            .and_then(|bytes| bytes.try_into().ok())
            .ok_or(Error::Unauthenticated)?;
        let key = ed25519_dalek::VerifyingKey::from_bytes(&public_key)
            .map_err(|_| Error::Unauthenticated)?;
        let now = now_ms();
        let ttl = request
            .expires_at_ms
            .checked_sub(now)
            .filter(|remaining| {
                *remaining != 0
                    && *remaining <= MAX_PROOF_TTL_MS
                    && request.expires_at_ms <= claims.expires_at.saturating_mul(1000)
            })
            .ok_or(Error::Unauthenticated)?;
        // Bind the proof to this exact advertised service and route. Context
        // below also checks this origin against the accepted signed Profile.
        check_proof(
            &key,
            &proof_input(
                &format!("{}{path}", self.policies.url),
                &request.actr_credential,
                &request.payload,
                request.expires_at_ms,
            ),
            &request.signature,
        )
        .map_err(|_| Error::Unauthenticated)?;
        self.nonces
            .set(
                &hex::encode(hash_bytes(&request.signature)),
                Some("verifier-https/1"),
                Duration::from_secs(ttl.div_ceil(1000)),
            )
            .await
            .map_err(|error| match error {
                NonceError::DuplicateNonce => Error::Unauthenticated,
                error => unavailable(error),
            })?;
        let payload = M::decode(request.payload).map_err(|_| Error::Invalid)?;
        Ok((
            Caller {
                id,
                claims,
                public_key,
            },
            payload,
        ))
    }

    async fn context(
        &self,
        conn: &mut SqliteConnection,
        caller: &Caller,
        requested_policy: &[u8],
    ) -> Result<Context> {
        let identity = identity(conn, &caller.id)
            .await?
            .ok_or(Error::Unauthenticated)?;
        if identity.kind != caller.claims.actr_type
            || identity.member != caller.claims.member
            || identity.client != caller.claims.client_key
            || identity.public_key.as_deref() != Some(caller.public_key.as_slice())
            || now_ms() >= caller.claims.expires_at.saturating_mul(1000)
        {
            return Err(Error::Unauthenticated);
        }
        let binding = VerifierPolicyBinding::get(&caller.id.realm, &mut *conn).await?;
        let policy = match self.policies.for_realm(&caller.id.realm, binding.as_ref()) {
            RealmPolicyLookup::Unconfigured => return Err(Error::NotConfigured),
            RealmPolicyLookup::Unavailable => return Err(Error::Policy),
            RealmPolicyLookup::Loaded(policy) => policy.clone(),
        };
        let document: String =
            sqlx::query_scalar("SELECT document FROM realm_profile WHERE realm = ?")
                .bind(&caller.id.realm)
                .fetch_optional(conn)
                .await?
                .ok_or(Error::NotConfigured)?;
        // Only accepted, signature-verified Profiles can enter this table.
        let profile: AppProfile = serde_json::from_str(&document).map_err(|_| Error::Trust)?;
        let config = profile.verifier.clone().ok_or(Error::NotConfigured)?;
        config.validate().map_err(|_| Error::Trust)?;
        if config.url != self.policies.url || profile.provider.id != self.profiles.provider_id() {
            return Err(Error::Trust);
        }
        if config.policy_bytes().map_err(|_| Error::Trust)? != policy.digest
            || requested_policy != policy.digest
        {
            return Err(Error::Policy);
        }
        // Package selection and Verifier policy both affect cached conclusions.
        let config_digest = hash_json(
            "actrium/verifier-configuration/2",
            serde_json::json!({ "verifier": config, "package_selection": profile.selection }),
        );
        Ok(Context {
            profile,
            config,
            config_digest,
            policy,
            owner: identity.owner,
        })
    }

    async fn sign(&self, realm: &str, config: &RealmVerifier, input: &[u8]) -> Result<Vec<u8>> {
        let key = config.key().map_err(|_| Error::Trust)?;
        let signature = self
            .profiles
            .sign_verifier_assurance(realm, key.as_bytes(), input)
            .await
            .map_err(unavailable)?
            .ok_or(Error::Trust)?;
        check_proof(&key, input, &signature).map_err(|_| Error::Trust)?;
        Ok(signature)
    }
}

struct Identity {
    kind: ActrType,
    member: String,
    client: String,
    public_key: Option<Vec<u8>>,
    owner: bool,
}

async fn identity(conn: &mut SqliteConnection, id: &ActrId) -> Result<Option<Identity>> {
    #[derive(sqlx::FromRow)]
    struct Row {
        actr_type: String,
        member_id: String,
        client_key_id: String,
        actr_public_key: Option<Vec<u8>>,
        role: String,
    }
    let row = sqlx::query_as::<_, Row>(
        "SELECT i.actr_type, i.member_id, i.client_key_id, i.actr_public_key, m.role
         FROM issued_actr_identity i
         JOIN realm r ON r.name = i.realm AND r.enabled AND r.status = 'active'
         JOIN realm_member m ON m.realm = i.realm AND m.member_id = i.member_id AND m.status = 'active'
         JOIN realm_client_key k ON k.realm = i.realm AND k.member_id = i.member_id
                               AND k.key_id = i.client_key_id AND k.revoked_at IS NULL
         WHERE i.realm = ?1 AND i.serial_number = ?2 AND NOT EXISTS (
             SELECT 1 FROM revoked_actr WHERE realm = ?1 AND serial_number = ?2
         )"
    ).bind(&id.realm).bind(id.serial_number as i64).fetch_optional(conn).await?;
    let Some(row) = row else { return Ok(None) };
    let kind = ActrType::from_string_repr(&row.actr_type).map_err(unavailable)?;
    Ok(Some(Identity {
        kind,
        member: row.member_id,
        client: row.client_key_id,
        public_key: row.actr_public_key,
        owner: row.role == "owner",
    }))
}

fn target_id(realm: &str, id: &str) -> Result<ActrId> {
    let id = canonical_actr_id(id).map_err(|_| Error::Invalid)?;
    if id.realm != realm {
        return Err(Error::Forbidden);
    }
    Ok(id)
}
