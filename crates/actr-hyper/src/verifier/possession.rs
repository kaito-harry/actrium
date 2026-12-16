//! Only the active managed identity signs a verified compute challenge.
use super::{CHANGED, Identity, TRUST_INVALID, VerifierError, identity};
use crate::{ActrRef, issuer_client::ActrKeySigner};
use actr_protocol::verifier::{
    compute::{
        context::Context,
        proofs::{Possession, VerifiedChallenge},
    },
    now_ms, principal_id,
};
use ed25519_dalek::VerifyingKey;

/// Present both fields to the Realm verifier. Never persist the credential in a receipt.
pub struct ComputeProof {
    pub credential: Vec<u8>,
    pub signature: [u8; 64],
}

fn current(identity: &Identity, expected: &Context, now: u64) -> bool {
    let claims = &identity.claims;
    let expires = claims.expires_at.saturating_mul(1000);
    identity.id == expected.subject.actr_id
        && claims.realm == expected.realm
        && claims.issuer == claims.realm
        && claims.audience == "actr.signaling"
        && !claims.member.is_empty()
        && principal_id(&claims.realm, &claims.member) == expected.subject.principal_id
        && now < expires
        && now < expected.expires_at_ms
        && expected.expires_at_ms <= expires
}

impl ActrRef {
    /// The verifier independently authenticates this credential and current membership.
    /// No request-controlled bytes are passed directly to the Actr key signer.
    pub async fn compute_possession(
        &self,
        challenge: &VerifiedChallenge<'_>,
    ) -> Result<ComputeProof, VerifierError> {
        let before = identity(&self.shared).await?;
        let now = now_ms();
        if self.is_shutting_down() || !current(&before, challenge.context(), now) {
            return Err(VerifierError(CHANGED));
        }
        let signer = &self.shared.actr_signer;
        let key = VerifyingKey::from_bytes(&signer.public_key())
            .map_err(|_| VerifierError(TRUST_INVALID))?;
        let input = challenge
            .proof_input(Possession::Actr, &key, now)
            .map_err(|_| VerifierError(TRUST_INVALID))?;
        let signature = signer
            .sign_payload(&input)
            .map_err(|_| VerifierError(TRUST_INVALID))?;
        let after = identity(&self.shared).await?;
        if before.generation != after.generation
            || before.credential != after.credential
            || !current(&after, challenge.context(), now_ms())
            || self.is_shutting_down()
        {
            return Err(VerifierError(CHANGED));
        }
        Ok(ComputeProof {
            credential: before.credential,
            signature,
        })
    }
}
