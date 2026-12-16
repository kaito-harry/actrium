//! Authenticated preparation of one pool-local OCI release.
//! Mount this opt-in router behind the host administrator's access control.
//! The host selects the allowed operator, deployment policy, pool and profile.
use crate::{
    protocol::{Backend, local::SignedRelease},
    store::Store,
};
use actr_protocol::verifier::now_ms;
use anyhow::{Result, ensure};
use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, State},
    http::StatusCode,
    routing::post,
};
use base64::{Engine, engine::general_purpose::STANDARD};
use ed25519_dalek::VerifyingKey;
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use uuid::Uuid;

#[derive(Clone)]
pub struct Policy {
    pub operator: VerifyingKey,
    pub audience: String,
    pub pool: Uuid,
    pub policy: String,
    pub hardware_profile: [u8; 32],
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Preparation {
    pub approval: SignedRelease,
    pub manifest: String,
    pub manifest_signature: String,
    pub front: String,
}

#[derive(Deserialize, Serialize)]
pub struct Prepared {
    pub service_id: Uuid,
    pub pool_id: Uuid,
    pub release: String,
}

impl Policy {
    /// The operator-signed release digest is the idempotency key. Neither
    /// application secrets nor a user-supplied storage path enter the store.
    pub fn prepare(&self, store: &Store, input: Preparation) -> Result<Prepared> {
        let checked = input
            .approval
            .verify(&self.operator, self.pool, &self.audience, now_ms())?;
        let r = checked.release();
        ensure!(
            r.policy == actr_protocol::verifier::compute::POLICY_VERSION
                && r.policy == self.policy
                && r.hardware_profile_sha256 == hex::encode(self.hardware_profile)
                && input.front.len() <= 22_369_624
                && input.manifest.len() <= actr_pack::MAX_REGISTRATION_MANIFEST_BYTES
                && input.manifest_signature.len() == 128,
            "local release outside approved policy"
        );
        checked.verify_metadata(
            input.manifest.as_bytes(),
            &hex::decode(input.manifest_signature)?,
            &STANDARD.decode(input.front)?,
        )?;
        let pool = store
            .pools()?
            .into_iter()
            .find(|p| p.id == self.pool)
            .ok_or_else(|| anyhow::anyhow!("unknown local pool"))?;
        ensure!(
            pool.enabled
                && pool.online
                && pool.capacity.backend == Backend::Vm
                && pool.capacity.architecture == "x86_64",
            "local OCI pool unavailable"
        );
        let release = hex::encode(r.digest()?);
        let service = store.prepare_local(&input.approval, &self.operator)?;
        Ok(Prepared {
            service_id: service.id,
            pool_id: self.pool,
            release,
        })
    }
}

#[derive(Clone)]
struct LocalState {
    store: Arc<Store>,
    policy: Policy,
}

async fn prepare(
    State(state): State<LocalState>,
    Json(input): Json<Preparation>,
) -> Result<Json<Prepared>, StatusCode> {
    tokio::task::spawn_blocking(move || state.policy.prepare(&state.store, input))
        .await
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?
        .map(Json)
        .map_err(|_| StatusCode::UNPROCESSABLE_ENTITY)
}

pub fn management_router(store: Arc<Store>, policy: Policy) -> Router {
    Router::new()
        .route("/services/local", post(prepare))
        .layer(DefaultBodyLimit::max(25 * 1024 * 1024))
        .with_state(LocalState { store, policy })
}
