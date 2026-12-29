//! Exchange one approved, active Agent operation for an ephemeral OSS GET.
//! Neither the Console bearer credential nor the signed URL enters the store.
use super::{Api, ApiError, PeerCertificate, PeerSpkiSha256, RoutePath, Shared, read_string};
use crate::publishers::read_bounded;
use actr_protocol::verifier::now_ms;
use anyhow::{Result, ensure};
use asp_protocol::authorization::{
    DirectDeploymentApproval, DirectDeploymentQuery, PackageDelivery, oss_signed_expiry,
};
use axum::{Extension, Json, extract::State, http::StatusCode};
use reqwest::{Client, Url};
use serde::Deserialize;
use std::{os::unix::fs::PermissionsExt, path::Path, time::Duration};
use uuid::Uuid;

pub struct PackageDeliveryClient {
    client: Client,
    endpoint: Url,
    token: String,
    bucket: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ObjectGrant {
    url: String,
    expires_at_ms: u64,
    sha256: String,
    size: u64,
}

fn unavailable() -> ApiError {
    ApiError(
        StatusCode::SERVICE_UNAVAILABLE,
        "Package delivery unavailable".into(),
    )
}

fn denied() -> ApiError {
    ApiError(StatusCode::FORBIDDEN, "No active package approval".into())
}

impl PackageDeliveryClient {
    pub fn new(origin: &str, token_file: &Path, bucket: &str) -> Result<Self> {
        let console = Url::parse(origin)?;
        ensure!(
            console.scheme() == "https"
                && console.domain().is_some()
                && console.origin().ascii_serialization() == origin,
            "package delivery requires a canonical Console HTTPS origin"
        );
        ensure!(
            (3..=63).contains(&bucket.len())
                && !bucket.starts_with('-')
                && !bucket.ends_with('-')
                && bucket
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-'),
            "invalid OSS bucket"
        );
        let md = token_file.symlink_metadata()?;
        ensure!(
            token_file.is_absolute()
                && md.is_file()
                && md.permissions().mode() & 0o037 == 0
                && md.len() <= 258,
            "invalid Console delivery token file"
        );
        let token = read_string(token_file)?;
        ensure!(
            (32..=256).contains(&token.len()) && token.bytes().all(|b| b.is_ascii_graphic()),
            "invalid Console delivery token"
        );
        Ok(Self {
            client: Client::builder()
                .use_rustls_tls()
                .https_only(true)
                .no_proxy()
                .redirect(reqwest::redirect::Policy::none())
                .timeout(Duration::from_secs(15))
                .build()?,
            endpoint: console.join("/api/asp/package-delivery")?,
            token,
            bucket: bucket.to_owned(),
        })
    }

    async fn issue(
        &self,
        query: &DirectDeploymentQuery,
        approval: &DirectDeploymentApproval,
    ) -> Api<ObjectGrant> {
        let release = &approval.release;
        let response = self
            .client
            .post(self.endpoint.clone())
            .bearer_auth(&self.token)
            .json(&serde_json::json!({
                "pool_id": approval.boot.pool_id,
                "service_id": query.service_id,
                "operation_id": query.operation_id,
                "revision": query.revision,
                "approval_sha256": hex::encode(approval.digest().map_err(|_| denied())?),
                "sha256": release.package.service.sha256,
                "size": release.size,
            }))
            .send()
            .await
            .map_err(|_| unavailable())?;
        if response.status() != StatusCode::OK {
            return Err(unavailable());
        }
        let body = read_bounded(response, 16 * 1024)
            .await
            .map_err(|_| unavailable())?;
        let grant: ObjectGrant = serde_json::from_slice(&body).map_err(|_| unavailable())?;
        if grant.size != release.size
            || grant.sha256 != release.package.service.sha256
            || oss_signed_expiry(&grant.url, &self.bucket, &grant.sha256, now_ms())
                != Some(grant.expires_at_ms)
        {
            return Err(unavailable());
        }
        Ok(grant)
    }
}

async fn current(
    state: &Shared,
    pool: Uuid,
    certificate: &str,
    spki: [u8; 32],
    query: &DirectDeploymentQuery,
) -> Api<DirectDeploymentApproval> {
    let app = state.clone();
    let fingerprint = certificate.to_owned();
    let q = query.clone();
    let approval = tokio::task::spawn_blocking(move || {
        app.store
            .package_approval_for_agent(pool, &fingerprint, spki, &q)
    })
    .await
    .map_err(|_| denied())?
    .map_err(|_| denied())?;
    if Some(&approval.release.audience) != state.asp_audience.as_ref() {
        return Err(denied());
    }
    Ok(approval)
}

pub(super) async fn grant(
    State(state): State<Shared>,
    RoutePath(pool): RoutePath<Uuid>,
    Extension(peer): Extension<PeerCertificate>,
    spki: Option<Extension<PeerSpkiSha256>>,
    Json(query): Json<DirectDeploymentQuery>,
) -> Api<Json<PackageDelivery>> {
    let (Some(certificate), Some(Extension(spki))) = (peer.0, spki) else {
        return Err(denied());
    };
    let approval = current(&state, pool, &certificate, spki.0, &query).await?;
    let console = state.package_delivery.as_ref().ok_or_else(unavailable)?;
    let grant = console.issue(&query, &approval).await?;
    // Never hold SQLite open across the network. A cancellation, boot change or
    // certificate rotation during the call must suppress delivery.
    if current(&state, pool, &certificate, spki.0, &query).await? != approval
        || grant.expires_at_ms <= now_ms()
    {
        return Err(denied());
    }
    tracing::info!(
        %pool,
        service = %query.service_id,
        operation = %query.operation_id,
        revision = query.revision,
        sha256 = %grant.sha256,
        bytes = grant.size,
        "Issued short-lived Beijing OSS package grant"
    );
    Ok(Json(PackageDelivery {
        query,
        approval,
        url: grant.url,
        expires_at_ms: grant.expires_at_ms,
    }))
}
