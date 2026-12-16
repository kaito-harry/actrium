//! Detached Ed25519 signatures over canonical compute transcripts.
//!
//! Reconstruct the expected context from trusted state and select keys from
//! the accepted Profile, registration, launch record and peer channel. The
//! verifier owns atomic challenge consumption, live policy and revocation.
//! No lab subject, fixture key or hardware-specific interpretation lives here.

use super::{
    Binding,
    context::{Context, Purpose},
};
use crate::{
    app_profile::jcs,
    verifier::{check_proof, hash_bytes, tagged_json},
};
use ed25519_dalek::{Signer, SigningKey, VerifyingKey};
use serde_json::json;

fn check(key: &VerifyingKey, input: &[u8], signature: &[u8]) -> Result<(), &'static str> {
    if key.is_weak() {
        return Err("weak compute signer");
    }
    check_proof(key, input, signature).map_err(|_| "invalid compute signature")
}

fn challenge_bytes(binding: &Binding) -> Vec<u8> {
    tagged_json(
        "actrium/compute-challenge/1",
        json!(hex::encode(binding.context)),
    )
}

/// Input for the existing Realm signer. Deliver the canonical context array
/// alongside the detached signature. The signer never receives a raw quote.
pub fn challenge_input(expected: &Context, now_ms: u64) -> Result<Vec<u8>, &'static str> {
    let binding = expected.verify(&expected.fields()?, now_ms)?;
    Ok(challenge_bytes(&binding))
}

/// A challenge verified against the expected authority and the local context.
pub struct VerifiedChallenge<'a> {
    expected: &'a Context,
    binding: Binding,
}

/// Require exact v1 wire bytes before allowing a participant to sign.
pub fn verify_challenge<'a>(
    expected: &'a Context,
    wire: &[u8],
    issuer: &VerifyingKey,
    signature: &[u8],
    now_ms: u64,
) -> Result<VerifiedChallenge<'a>, &'static str> {
    let binding = expected.verify_bytes(wire, now_ms)?;
    check(issuer, &challenge_bytes(&binding), signature)?;
    Ok(VerifiedChallenge { expected, binding })
}

/// The launcher commits to the original evidence. The two endpoint roles
/// commit to their X25519 public keys from the authenticated inner handshake.
/// Signing the handshake still requires separate DH key confirmation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Possession {
    Actr,
    Launcher { evidence_digest: [u8; 32] },
    Guest { agreement_key: [u8; 32] },
    Peer { agreement_key: [u8; 32] },
}

impl VerifiedChallenge<'_> {
    pub fn context(&self) -> &Context {
        self.expected
    }

    pub fn binding(&self) -> &Binding {
        &self.binding
    }

    /// Sign only after checking the local role, endpoint key and challenge.
    /// A managed Actor can pass these bytes to its existing identity signer.
    pub fn proof_input(
        &self,
        role: Possession,
        signer: &VerifyingKey,
        now_ms: u64,
    ) -> Result<Vec<u8>, &'static str> {
        let ctx = self.expected;
        if now_ms >= ctx.expires_at_ms || signer.is_weak() {
            return Err("expired challenge or weak compute signer");
        }
        let session = ctx.purpose == Purpose::ServeSession;
        let (domain, commitment) = match role {
            Possession::Actr => {
                if hash_bytes(signer.as_bytes()) != ctx.actr_key_digest {
                    return Err("different Actr credential");
                }
                ("actrium/compute-actr-proof/1", None)
            }
            Possession::Launcher { evidence_digest } => {
                if !session && hash_bytes(signer.as_bytes()) != ctx.recipient_key_digest {
                    return Err("different admission recipient");
                }
                ("actrium/compute-launcher-proof/1", Some(evidence_digest))
            }
            Possession::Guest { agreement_key } => {
                if session && hash_bytes(&agreement_key) != ctx.recipient_key_digest {
                    return Err("different session recipient");
                }
                ("actrium/compute-guest-proof/1", Some(agreement_key))
            }
            Possession::Peer { agreement_key } if session => {
                ("actrium/compute-peer-proof/1", Some(agreement_key))
            }
            Possession::Peer { .. } => return Err("peer proof outside a serving session"),
        };
        if commitment == Some([0; 32]) {
            return Err("missing proof commitment");
        }
        Ok(jcs(&json!([
            domain,
            hex::encode(self.binding.context),
            hex::encode(signer.as_bytes()),
            commitment.map(hex::encode),
        ]))
        .into_bytes())
    }

    /// Sign with a local participant key. Never pass a Realm signer here.
    pub fn sign(
        &self,
        role: Possession,
        key: &SigningKey,
        now_ms: u64,
    ) -> Result<[u8; 64], &'static str> {
        let input = self.proof_input(role, &key.verifying_key(), now_ms)?;
        Ok(key.sign(&input).to_bytes())
    }

    /// Supply the authorized role and key from the live launch or peer record.
    /// Trusting a key supplied alongside its signature defeats possession checks.
    pub fn verify(
        &self,
        role: Possession,
        key: &VerifyingKey,
        signature: &[u8],
        now_ms: u64,
    ) -> Result<(), &'static str> {
        check(key, &self.proof_input(role, key, now_ms)?, signature)
    }
}

/// Result fields outside the 24-field context. Compute the assessment digest
/// from the exact approved projection of provider versions, coverage, findings
/// and decision. Derive the evidence digest from the submitted evidence.
#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResultClaims {
    pub id: [u8; 16],
    pub revocation_generation: u64,
    pub issued_at_ms: u64,
    pub not_after_ms: u64,
    pub evidence_digest: [u8; 32],
    pub assessment_digest: [u8; 32],
}

/// Independently resolved current result pointer and earliest deadline
/// across the active lease, policy, collateral and prerequisite authorizations.
#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CurrentResult {
    pub id: [u8; 16],
    pub revocation_generation: u64,
    pub deadline_ms: u64,
}

impl ResultClaims {
    /// Construct the exact input for Realm signing. The signed context digest
    /// includes the model, archive, key, independent revisions and channel.
    pub fn signing_input(&self, expected: &Context) -> Result<Vec<u8>, &'static str> {
        if self.id == [0; 16]
            || self.issued_at_ms == 0
            || self.issued_at_ms >= self.not_after_ms
            || self.evidence_digest == [0; 32]
            || self.assessment_digest == [0; 32]
        {
            return Err("invalid compute result");
        }
        // Issuance must follow a live challenge. The resulting authorization
        // can remain valid after that challenge has been consumed.
        let binding = expected.verify(&expected.fields()?, self.issued_at_ms)?;
        Ok(jcs(&json!([
            "actrium/compute-result/1",
            hex::encode(binding.context),
            hex::encode(self.id),
            self.revocation_generation.to_string(),
            self.issued_at_ms.to_string(),
            self.not_after_ms.to_string(),
            hex::encode(self.evidence_digest),
            hex::encode(self.assessment_digest),
        ]))
        .into_bytes())
    }

    /// Verify the signed projection against the current scope and live state.
    /// A valid signature alone makes no policy decision about the assessment.
    pub fn verify(
        &self,
        expected: &Context,
        current: &CurrentResult,
        issuer: &VerifyingKey,
        signature: &[u8],
        now_ms: u64,
    ) -> Result<(), &'static str> {
        if self.id != current.id
            || self.revocation_generation != current.revocation_generation
            || self.not_after_ms > current.deadline_ms
            || !(self.issued_at_ms..self.not_after_ms).contains(&now_ms)
        {
            return Err("stale or superseded compute result");
        }
        check(issuer, &self.signing_input(expected)?, signature)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::verifier::compute::context::tests::fixture;

    fn key(byte: u8) -> SigningKey {
        SigningKey::from_bytes(&[byte; 32])
    }

    fn challenge(ctx: &Context) -> VerifiedChallenge<'_> {
        let now = ctx.expires_at_ms - 500;
        let wire = jcs(&json!(ctx.fields().unwrap()));
        let sig = key(40).sign(&challenge_input(ctx, now).unwrap());
        verify_challenge(
            ctx,
            wire.as_bytes(),
            &key(40).verifying_key(),
            &sig.to_bytes(),
            now,
        )
        .unwrap()
    }

    #[test]
    fn challenge_is_canonical_scoped_and_expiring() {
        let ctx = fixture();
        let now = ctx.expires_at_ms - 500;
        let issuer = key(40);
        let public = issuer.verifying_key();
        let wire = jcs(&json!(ctx.fields().unwrap()));
        let sig = issuer.sign(&challenge_input(&ctx, now).unwrap()).to_bytes();
        // Independent Ed25519 signature over the synthetic binding vector.
        assert_eq!(
            hex::encode(sig),
            concat!(
                "60aa08966bb6ccdd7cc22e71603af355befa79dc2ef1a58e9b0c58d7e9e7c788",
                "591e68f62aeb6eff07b08e180467a504c6d7b34d317a4e810a30f938eec3c10e"
            )
        );
        let valid = |ctx: &Context, wire: &str, key: &VerifyingKey, sig: &[u8], now| {
            verify_challenge(ctx, wire.as_bytes(), key, sig, now).is_ok()
        };
        assert!(valid(&ctx, &wire, &public, &sig, now));
        assert!(!valid(&ctx, &wire, &public, &sig, ctx.expires_at_ms));
        assert!(!valid(&ctx, &format!("{wire}\n"), &public, &sig, now));
        assert!(!valid(&ctx, &wire, &public, &sig[..63], now));
        assert!(!valid(&ctx, &wire, &key(41).verifying_key(), &sig, now));
        let mut noncanonical = sig;
        noncanonical[32..].fill(0xff);
        assert!(!valid(&ctx, &wire, &public, &noncanonical, now));
        let legacy = json!({
            "domain": "example/challenge/1",
            "context": ctx.fields().unwrap(),
            "digest": hex::encode(hash_bytes(wire.as_bytes())),
        });
        let legacy_sig = issuer.sign(jcs(&legacy).as_bytes()).to_bytes();
        assert!(!valid(&ctx, &wire, &public, &legacy_sig, now));
        let weak = VerifyingKey::from_bytes(&[0; 32]).unwrap();
        assert!(!valid(&ctx, &wire, &weak, &sig, now));
        for changed in [
            Context {
                channel_digest: [3; 32],
                ..ctx.clone()
            },
            Context {
                model_digest: [4; 32],
                ..ctx.clone()
            },
            Context {
                purpose: Purpose::RuntimeAdmission,
                ..ctx.clone()
            },
        ] {
            let other = jcs(&json!(changed.fields().unwrap()));
            assert!(!valid(&changed, &wire, &public, &sig, now));
            assert!(!valid(&changed, &other, &public, &sig, now));
        }
    }

    #[test]
    fn possession_binds_role_credential_and_commitment() {
        let actor = key(11);
        let guest_key = [4; 32];
        let ctx = Context {
            actr_key_digest: hash_bytes(actor.verifying_key().as_bytes()),
            recipient_key_digest: hash_bytes(&guest_key),
            ..fixture()
        };
        let checked = challenge(&ctx);
        let now = ctx.expires_at_ms - 2;
        let roles = [
            Possession::Actr,
            Possession::Launcher {
                evidence_digest: guest_key,
            },
            Possession::Guest {
                agreement_key: guest_key,
            },
            Possession::Peer {
                agreement_key: guest_key,
            },
        ];
        // Use the same key and payload to isolate signature domain separation.
        let public = actor.verifying_key();
        for role in roles {
            let sig = checked.sign(role, &actor, now).unwrap();
            for other in roles {
                assert_eq!(
                    checked.verify(other, &public, &sig, now).is_ok(),
                    role == other
                );
            }
            assert!(
                checked
                    .verify(role, &key(12).verifying_key(), &sig, now)
                    .is_err()
            );
            assert!(
                checked
                    .verify(role, &public, &sig, ctx.expires_at_ms)
                    .is_err()
            );
            assert!(checked.sign(role, &actor, ctx.expires_at_ms).is_err());
        }
        let sig = checked.sign(roles[1], &actor, now).unwrap();
        assert!(
            checked
                .verify(
                    Possession::Launcher {
                        evidence_digest: [7; 32]
                    },
                    &public,
                    &sig,
                    now
                )
                .is_err()
        );
        assert!(checked.sign(Possession::Actr, &key(12), now).is_err());
        assert!(
            checked
                .sign(
                    Possession::Guest {
                        agreement_key: [7; 32]
                    },
                    &actor,
                    now
                )
                .is_err()
        );
        let admission = Context {
            purpose: Purpose::RuntimeAdmission,
            recipient_key_digest: hash_bytes(public.as_bytes()),
            ..ctx
        };
        let checked = challenge(&admission);
        assert!(checked.sign(roles[3], &actor, now).is_err());
        assert!(checked.sign(roles[1], &key(12), now).is_err());
        assert!(checked.verify(roles[1], &public, &sig, now).is_err());
        assert!(checked.sign(roles[1], &actor, now).is_ok());
    }

    #[test]
    fn result_checks_current_pointer_scope_coverage_and_source_deadlines() {
        let ctx = fixture();
        let issuer = key(40);
        let now = ctx.expires_at_ms;
        let claims = ResultClaims {
            id: [0xab; 16],
            revocation_generation: 14,
            issued_at_ms: now - 500,
            not_after_ms: now + 500,
            evidence_digest: [0xbc; 32],
            assessment_digest: [0xcd; 32],
        };
        let current = CurrentResult {
            id: claims.id,
            revocation_generation: 14,
            deadline_ms: now + 500,
        };
        let sig = issuer.sign(&claims.signing_input(&ctx).unwrap()).to_bytes();
        assert_eq!(
            hex::encode(sig),
            concat!(
                "8e24c1001abfc453006f56b4812fa3003ae32a6efc7065ed2c2d3dc72c689d7f",
                "9b64436ec78679546ff688996062ad9a197269a57ec601c1e743944ce7d68100"
            )
        );
        let valid = |claims: ResultClaims, current: CurrentResult, ctx: &Context, now| {
            claims
                .verify(ctx, &current, &issuer.verifying_key(), &sig, now)
                .is_ok()
        };
        assert!(valid(claims, current, &ctx, now));
        assert!(!valid(claims, current, &ctx, now - 501));
        assert!(!valid(claims, current, &ctx, now + 500));
        assert!(!valid(
            claims,
            current,
            &Context {
                archive_digest: [5; 32],
                ..ctx.clone()
            },
            now
        ));
        for stale in [
            CurrentResult {
                id: [3; 16],
                ..current
            },
            CurrentResult {
                revocation_generation: 15,
                ..current
            },
            CurrentResult {
                deadline_ms: now + 499,
                ..current
            },
        ] {
            assert!(!valid(claims, stale, &ctx, now));
        }
        for changed in [
            ResultClaims {
                evidence_digest: [7; 32],
                ..claims
            },
            ResultClaims {
                assessment_digest: [8; 32],
                ..claims
            },
            ResultClaims {
                not_after_ms: now + 499,
                ..claims
            },
        ] {
            assert!(!valid(changed, current, &ctx, now));
        }
        assert!(
            ResultClaims {
                issued_at_ms: now,
                ..claims
            }
            .signing_input(&ctx)
            .is_err()
        );
    }
}
