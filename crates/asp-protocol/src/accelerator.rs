//! Exclusive single-accelerator assignments. The ordinary placement reservation
//! is independent of this renewable, per-instance fencing generation.
use actr_protocol::{app_profile::jcs, verifier::hash_bytes};
use anyhow::{Result, ensure};
use ed25519_dalek::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
use serde_json::json;
use uuid::Uuid;

pub const MAX_LEASE_MS: u64 = 1_800_000;
pub const MAX_OBSERVATION_MS: u64 = 30_000;

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Owner {
    pub pool_id: Uuid,
    pub slot: u32,
    pub service_id: Uuid,
    pub operation_id: Uuid,
    pub instance_id: Uuid,
    pub revision: u64,
    pub release_digest: [u8; 32],
}

impl Owner {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.slot == 0
                && self.revision > 0
                && self.release_digest != [0; 32]
                && [
                    self.pool_id,
                    self.service_id,
                    self.operation_id,
                    self.instance_id
                ]
                .iter()
                .all(|id| !id.is_nil()),
            "invalid accelerator owner"
        );
        Ok(())
    }

    /// Stable through renewal. A new operation or instance changes the digest.
    pub fn digest(&self) -> Result<[u8; 32]> {
        self.validate()?;
        Ok(hash_bytes(
            jcs(&json!([
                "actrium/asp-accelerator-owner/1",
                self.pool_id,
                self.slot,
                self.service_id,
                self.operation_id,
                self.instance_id,
                self.revision.to_string(),
                hex::encode(self.release_digest),
            ]))
            .as_bytes(),
        ))
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Lease {
    pub owner: Owner,
    pub generation: u64,
    pub issued_at_ms: u64,
    pub expires_at_ms: u64,
}

impl Lease {
    pub fn validate(&self) -> Result<()> {
        self.owner.validate()?;
        ensure!(
            self.generation > 0
                && self.issued_at_ms > 0
                && self.expires_at_ms > self.issued_at_ms
                && self.expires_at_ms - self.issued_at_ms <= MAX_LEASE_MS,
            "invalid accelerator generation or validity"
        );
        Ok(())
    }
}

/// A fresh response to an authenticated slot lookup. The issuer is selected
/// by the launcher from the accepted deployment, never from the response.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Observation {
    pub lease: Lease,
    pub observed_at_ms: u64,
    pub device_digest: [u8; 32],
    pub deployment_digest: [u8; 32],
    pub challenge: [u8; 32],
    pub revoked: bool,
}

impl Observation {
    pub fn signing_input(&self) -> Result<Vec<u8>> {
        let l = &self.lease;
        l.validate()?;
        ensure!(
            self.observed_at_ms >= l.issued_at_ms
                && self
                    .observed_at_ms
                    .checked_add(MAX_OBSERVATION_MS)
                    .is_some()
                && self.device_digest != [0; 32]
                && self.deployment_digest != [0; 32]
                && self.challenge != [0; 32],
            "missing accelerator commitment"
        );
        Ok(jcs(&json!([
            "actrium/asp-accelerator-observation/1",
            hex::encode(l.owner.digest()?),
            l.generation.to_string(),
            l.issued_at_ms.to_string(),
            l.expires_at_ms.to_string(),
            self.observed_at_ms.to_string(),
            hex::encode(self.device_digest),
            hex::encode(self.deployment_digest),
            hex::encode(self.challenge),
            self.revoked,
        ]))
        .into_bytes())
    }

    /// Verify the independently selected slot and a single-use lookup challenge.
    /// A revoked observation is suitable only for fencing and cleanup.
    pub fn verify(
        &self,
        signer: &VerifyingKey,
        signature: &[u8],
        owner: &Owner,
        expected_challenge: [u8; 32],
        now_ms: u64,
    ) -> Result<()> {
        ensure!(
            !signer.is_weak()
                && &self.lease.owner == owner
                && self.challenge == expected_challenge
                && now_ms
                    .checked_sub(self.observed_at_ms)
                    .is_some_and(|age| age < MAX_OBSERVATION_MS)
                && (self.revoked || now_ms < self.lease.expires_at_ms),
            "stale or unrelated accelerator observation"
        );
        signer.verify_strict(&self.signing_input()?, &Signature::from_slice(signature)?)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    #[test]
    fn issuance_is_bound_to_all_fencing_inputs() {
        let owner = Owner {
            pool_id: Uuid::from_u128(1),
            slot: 0,
            service_id: Uuid::from_u128(2),
            operation_id: Uuid::from_u128(3),
            instance_id: Uuid::from_u128(4),
            revision: 1,
            release_digest: [2; 32],
        };
        let lease = Lease {
            owner,
            generation: 1,
            issued_at_ms: 5,
            expires_at_ms: 100,
        };
        let o = Observation {
            lease,
            observed_at_ms: 5,
            device_digest: [3; 32],
            deployment_digest: [4; 32],
            challenge: [5; 32],
            revoked: false,
        };
        let key = SigningKey::from_bytes(&[6; 32]);
        let sig = key.sign(&o.signing_input().unwrap()).to_bytes();
        let verify =
            |x: &Observation, t| x.verify(&key.verifying_key(), &sig, &owner, o.challenge, t);
        verify(&o, 5).unwrap();
        assert!(verify(&o, 4).is_err());
        assert!(verify(&o, 100).is_err());
        let revoked = Observation {
            revoked: true,
            observed_at_ms: 200,
            ..o.clone()
        };
        let fresh = key.sign(&revoked.signing_input().unwrap()).to_bytes();
        assert!(
            revoked
                .verify(&key.verifying_key(), &fresh, &owner, o.challenge, 200)
                .is_ok()
        );
        assert!(
            revoked
                .verify(
                    &key.verifying_key(),
                    &fresh,
                    &owner,
                    o.challenge,
                    200 + MAX_OBSERVATION_MS
                )
                .is_err()
        );
        let mut wrong = o.clone();
        wrong.lease.generation += 1;
        assert!(verify(&wrong, 99).is_err());
        for other in [
            Observation {
                revoked: true,
                ..o.clone()
            },
            Observation {
                challenge: [9; 32],
                ..o.clone()
            },
            Observation {
                deployment_digest: [9; 32],
                ..o.clone()
            },
            Observation {
                device_digest: [9; 32],
                ..o.clone()
            },
        ] {
            assert!(verify(&other, 6).is_err());
        }
        for changed in [
            Owner { slot: 1, ..owner },
            Owner {
                release_digest: [0; 32],
                ..owner
            },
            Owner {
                revision: 0,
                ..owner
            },
            Owner {
                instance_id: Uuid::nil(),
                ..owner
            },
        ] {
            assert!(changed.validate().is_err());
        }
    }
}
