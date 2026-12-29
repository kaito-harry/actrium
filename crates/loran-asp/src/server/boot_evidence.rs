//! Fresh boot material exchange on the Agent mTLS listener only.
use super::{Api, ApiError, PeerCertificate, PeerSpkiSha256, Shared};
use asp_protocol::boot_evidence::{
    BootQuery, EvidenceRequest, EvidenceResponse, MAX_BOOT_EVIDENCE_BYTES, MaterialsResponse,
};
use axum::{
    Extension, Json, Router,
    body::Bytes,
    extract::{DefaultBodyLimit, Path, State},
    http::StatusCode,
    routing::post,
};
use uuid::Uuid;

pub(super) fn routes() -> Router<Shared> {
    Router::new()
        .route(
            "/v1/agent/{id}/boot-materials",
            post(materials).layer(DefaultBodyLimit::max(2048)),
        )
        .route(
            "/v1/agent/{id}/boot-evidence",
            post(report).layer(DefaultBodyLimit::max(MAX_BOOT_EVIDENCE_BYTES)),
        )
}

fn denied() -> ApiError {
    ApiError(StatusCode::FORBIDDEN, "Fresh boot exchange denied".into())
}

async fn materials(
    State(app): State<Shared>,
    Path(pool): Path<Uuid>,
    Extension(peer): Extension<PeerCertificate>,
    spki: Option<Extension<PeerSpkiSha256>>,
    bytes: Bytes,
) -> Api<Json<MaterialsResponse>> {
    let (Some(cert), Some(Extension(key))) = (peer.0, spki) else {
        return Err(denied());
    };
    let query: BootQuery = serde_json::from_slice(&bytes).map_err(|_| denied())?;
    if query.nonce == [0; 32] {
        return Err(denied());
    }
    tokio::task::spawn_blocking(move || {
        let materials = app
            .store
            .boot_materials_for_agent(pool, &cert, key.0, &query.boot)
            .map_err(|_| denied())?;
        Ok(Json(MaterialsResponse { query, materials }))
    })
    .await
    .map_err(|_| denied())?
}

async fn report(
    State(app): State<Shared>,
    Path(pool): Path<Uuid>,
    Extension(peer): Extension<PeerCertificate>,
    spki: Option<Extension<PeerSpkiSha256>>,
    bytes: Bytes,
) -> Api<Json<EvidenceResponse>> {
    let (Some(cert), Some(Extension(key))) = (peer.0, spki) else {
        return Err(denied());
    };
    tokio::task::spawn_blocking(move || {
        // Reject duplicate members before flattening the transport nonce.
        // Never reflect evidence bodies or parser errors to the client.
        let EvidenceRequest { nonce, evidence } =
            serde_json::from_slice(&bytes).map_err(|_| denied())?;
        if nonce == [0; 32] {
            return Err(denied());
        }
        app.store
            .observe_boot_evidence(pool, &cert, key.0, &evidence)
            .map_err(|_| denied())?;
        Ok(Json(EvidenceResponse {
            query: BootQuery {
                boot: evidence.boot,
                nonce,
            },
            accepted: true,
        }))
    })
    .await
    .map_err(|_| denied())?
}
