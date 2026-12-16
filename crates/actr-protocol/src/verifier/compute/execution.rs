//! Shared signed projections for protected VM execution. A launcher verifies
//! these against the actual ASP assignment before sending any evidence.
use super::{
    context::{Context, Purpose},
    proofs::{CurrentResult, ResultClaims},
    receipt::{Assessment, Receipt},
};
use crate::verifier::{ActrStateRef, canonical_actr_id, hash_bytes, hash_json};
use ed25519_dalek::VerifyingKey;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use uuid::Uuid;

/// Static operator-approved inputs. Keep the live generation and endpoint
/// keys out of this digest to avoid a circular dependence on an assignment.
#[derive(Clone, Debug, Serialize, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Deployment {
    pub realm: String,
    pub service: Uuid,
    pub pool: Uuid,
    pub release: [u8; 32],
    pub profile: [u8; 32],
    pub profile_sequence: u64,
    pub archive: [u8; 32],
    pub manifest: [u8; 32],
    pub model: [u8; 32],
    pub guest: [u8; 32],
    pub reference: [u8; 32],
    pub hardware_profile: [u8; 32],
    pub inventory: [u8; 32],
    pub device: [u8; 32],
    pub launcher: [u8; 32],
    pub verifier: [u8; 32],
    pub peer: [u8; 32],
    pub expires_ms: u64,
}

impl Deployment {
    pub fn signing_input(&self) -> Result<Vec<u8>, &'static str> {
        if self.pool.is_nil()
            || self.service.is_nil()
            || self.profile_sequence == 0
            || self.expires_ms == 0
            || self.expires_ms >= 1 << 53
            || self.profile_sequence >= 1 << 53
            || crate::uri::parse_realm_name(&self.realm).is_err()
            || [
                self.release,
                self.profile,
                self.archive,
                self.manifest,
                self.model,
                self.guest,
                self.reference,
                self.hardware_profile,
                self.inventory,
                self.device,
            ]
            .contains(&[0; 32])
            || self.verifier == self.launcher
            || self.launcher == self.peer
            || self.verifier == self.peer
        {
            return Err("incomplete compute deployment");
        }
        for raw in [&self.launcher, &self.verifier, &self.peer] {
            if VerifyingKey::from_bytes(raw)
                .map_err(|_| "bad execution key")?
                .is_weak()
            {
                return Err("weak execution key");
            }
        }
        Ok(crate::app_profile::jcs(&json!(["actrium/compute-deployment/1", self])).into_bytes())
    }
    pub fn digest(&self) -> Result<[u8; 32], &'static str> {
        Ok(hash_bytes(&self.signing_input()?))
    }
    pub fn verify(
        &self,
        operator: &VerifyingKey,
        sig: &[u8],
        now: u64,
    ) -> Result<(), &'static str> {
        if operator.is_weak()
            || now >= self.expires_ms
            || [self.launcher, self.verifier, self.peer].contains(operator.as_bytes())
        {
            return Err("expired or untrusted deployment");
        }
        crate::verifier::check_proof(operator, &self.signing_input()?, sig)
            .map_err(|_| "invalid deployment signature")
    }
}

/// The OS supervisor authenticates these observations before registration.
#[derive(Clone, Debug, Serialize, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Launch {
    pub actor: String,
    pub operation: Uuid,
    pub revision: u64,
    pub generation: u64,
    pub instance: Uuid,
    pub deployment: [u8; 32],
    pub inventory: [u8; 32],
    pub entry: [u8; 32],
    pub applied_config: [u8; 32],
    pub guest_sign: [u8; 32],
    pub guest_dh: [u8; 32],
    pub sandbox: String,
}

impl Launch {
    pub fn digest(&self, approved: &Deployment) -> Result<[u8; 32], &'static str> {
        if self.deployment != approved.digest()?
            || self.inventory != approved.inventory
            || self.entry != approved.guest
            || self.operation.is_nil()
            || self.instance.is_nil()
            || self.revision == 0
            || self.generation == 0
            || self.revision >= 1 << 53
            || self.generation >= 1 << 53
            || self.guest_sign == self.guest_dh
            || self.guest_dh == [0; 32]
            || self.applied_config == [0; 32]
            || self.sandbox != "syd-oci/1"
            || canonical_actr_id(&self.actor)
                .map_err(|_| "bad managed Actr")?
                .realm
                != approved.realm
            || VerifyingKey::from_bytes(&self.guest_sign)
                .map_err(|_| "bad Guest key")?
                .is_weak()
        {
            return Err("invalid protected launch");
        }
        Ok(hash_json("actrium/compute-launch/1", json!(self)))
    }
}

/// This state is resolved by Loran from signed registrations and durable
/// revision history. The launcher independently checks the Actr credential.
#[derive(Clone, Debug, Serialize, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Registration {
    pub principal: String,
    pub actor_key: [u8; 32],
    pub state: [u8; 32],
    pub revision: u64,
    pub policy: [u8; 32],
}

#[derive(Clone, Debug, Serialize, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Challenge {
    pub id: [u8; 16],
    pub nonce: [u8; 32],
    pub expires_ms: u64,
    /// Absent for launcher admission. The session key is selected by the Front.
    pub peer_dh: Option<[u8; 32]>,
}

impl Challenge {
    pub fn context(
        &self,
        d: &Deployment,
        l: &Launch,
        r: &Registration,
    ) -> Result<Context, &'static str> {
        let launch_digest = l.digest(d)?;
        if self.id == [0; 16]
            || self.nonce == [0; 32]
            || self.expires_ms > d.expires_ms
            || VerifyingKey::from_bytes(&r.actor_key)
                .map_err(|_| "bad registered key")?
                .is_weak()
        {
            return Err("invalid challenge");
        }
        let (purpose, audience, recipient, channel) = if let Some(peer) = self.peer_dh {
            if peer == [0; 32] || peer == l.guest_dh {
                return Err("invalid session endpoint");
            }
            (
                Purpose::ServeSession,
                "session-peer",
                l.guest_dh,
                json!([
                    "actrium/session/1",
                    l.instance,
                    hex::encode(l.guest_sign),
                    hex::encode(l.guest_dh),
                    hex::encode(peer),
                    hex::encode(d.peer)
                ]),
            )
        } else {
            (
                Purpose::RuntimeAdmission,
                "runtime-verifier",
                d.launcher,
                json!(["control", l.instance, hex::encode(d.launcher)]),
            )
        };
        let ctx = Context {
            challenge_id: self.id,
            nonce: self.nonce,
            realm: d.realm.clone(),
            subject: ActrStateRef {
                actr_id: l.actor.clone(),
                principal_id: r.principal.clone(),
                revision: r.revision,
                actr_state_digest: r.state.to_vec().into(),
            },
            actr_key_digest: hash_bytes(&r.actor_key),
            instance_id: l.instance,
            service_id: d.service,
            deployment_revision: l.revision,
            lease_generation: l.generation,
            profile_sequence: d.profile_sequence,
            policy_digest: r.policy,
            deployment_digest: l.deployment,
            reference_digest: d.reference,
            launch_digest,
            audience: audience.to_owned(),
            purpose,
            model_digest: d.model,
            archive_digest: d.archive,
            recipient_key_digest: hash_bytes(&recipient),
            channel_digest: hash_bytes(crate::app_profile::jcs(&channel).as_bytes()),
            expires_at_ms: self.expires_ms,
        };
        ctx.fields()?;
        Ok(ctx)
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Grant {
    pub challenge: Challenge,
    pub claims: ResultClaims,
    pub assessment: Assessment,
    pub current: CurrentResult,
    pub signature: String,
    /// A second signed projection understood by the isolated OCI Guest.
    pub ticket: Value,
}

impl Grant {
    pub fn receipt<'a>(&'a self, signature: &'a [u8; 64]) -> Receipt<'a> {
        Receipt {
            claims: &self.claims,
            assessment: &self.assessment,
            signature,
        }
    }
    pub fn signature_bytes(&self) -> Result<[u8; 64], &'static str> {
        let mut bytes = [0; 64];
        hex::decode_to_slice(&self.signature, &mut bytes).map_err(|_| "bad result signature")?;
        if self.signature != hex::encode(bytes) {
            return Err("noncanonical signature");
        }
        Ok(bytes)
    }
}
