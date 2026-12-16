//! Authenticated projection shared by the Realm, launcher and relying endpoint.
//! The verifier owns platform policy and the current-result pointer.
use super::{
    context::{Context, Purpose},
    evidence::{Coverage, EvidenceCoverage},
    proofs::{CurrentResult, ResultClaims},
};
use crate::verifier::hash_json;
use ed25519_dalek::VerifyingKey;
use serde_json::json;

#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum Permission {
    Deny,
    Allow,
}

/// A vendor adapter must reject all other statuses before projecting a TCB.
#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
pub enum Tcb {
    UpToDate,
    OutOfDate,
}

impl Tcb {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::UpToDate => "UpToDate",
            Self::OutOfDate => "OutOfDate",
        }
    }
}

/// Reproduce only the warning projection of an authenticated assessment.
/// The server alone checks hardware evidence and authorizes admission.
pub fn expected_warnings(
    tcb: Tcb,
    coverage: EvidenceCoverage,
) -> Result<Vec<String>, &'static str> {
    if coverage.cpu != Coverage::Verified
        || coverage.boot != Coverage::Verified
        || coverage.accelerator != Coverage::Verified
        || coverage.attachment == Coverage::Contradicted
    {
        return Err("missing or conflicting hardware coverage");
    }
    let mut warnings = Vec::new();
    if tcb == Tcb::OutOfDate {
        warnings.push("CPU_TCB_OUT_OF_DATE".into())
    }
    if coverage.attachment == Coverage::Unknown {
        warnings.push("GPU_PHYSICAL_BINDING_UNKNOWN".into())
    }
    Ok(warnings)
}

pub fn check_advisories(ids: &[String]) -> Result<(), &'static str> {
    let mut seen = std::collections::BTreeSet::new();
    for id in ids {
        if id.is_empty() || !id.bytes().all(|b| b.is_ascii_graphic()) || !seen.insert(id) {
            return Err("invalid advisory list");
        }
    }
    Ok(())
}

/// The digest of the detailed verifier findings covers all provider versions,
/// references, TCB observations, exceptions and reasons for absent coverage.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Assessment {
    pub permission: Permission,
    pub policy_version: String,
    pub tcb: Tcb,
    pub advisories: Vec<String>,
    pub warnings: Vec<String>,
    pub coverage: EvidenceCoverage,
    pub profile_digest: [u8; 32],
    pub findings_digest: [u8; 32],
    pub previous: Option<[u8; 16]>,
    pub admission: Option<[u8; 16]>,
}

impl Assessment {
    pub fn digest(&self) -> Result<[u8; 32], &'static str> {
        if self.profile_digest == [0; 32]
            || self.findings_digest == [0; 32]
            || self.previous == Some([0; 16])
            || self.admission == Some([0; 16])
        {
            return Err("missing assessment commitment");
        }
        if self.policy_version != super::POLICY_VERSION {
            return Err("unsupported admission policy");
        }
        check_advisories(&self.advisories)?;
        if self.permission == Permission::Allow
            && self.warnings != expected_warnings(self.tcb, self.coverage)?
        {
            return Err("inconsistent admission warnings");
        }
        Ok(hash_json(
            "actrium/compute-assessment/2",
            json!([
                self.policy_version,
                self.permission,
                self.tcb,
                self.advisories,
                self.warnings,
                self.coverage,
                hex::encode(self.profile_digest),
                hex::encode(self.findings_digest),
                self.previous.map(hex::encode),
                self.admission.map(hex::encode),
            ]),
        ))
    }
}

/// The semantic checks supplement the normal Realm signature validation.
/// Pass a current pointer and profile from authenticated, live policy state.
pub struct Receipt<'a> {
    pub claims: &'a ResultClaims,
    pub assessment: &'a Assessment,
    pub signature: &'a [u8],
}

impl Receipt<'_> {
    pub fn verify_default(
        &self,
        ctx: &Context,
        current: &CurrentResult,
        approved_profile_digest: [u8; 32],
        signer: &VerifyingKey,
        now: u64,
    ) -> Result<(), &'static str> {
        self.claims
            .verify(ctx, current, signer, self.signature, now)?;
        let a = self.assessment;
        if a.permission != Permission::Allow
            || a.profile_digest != approved_profile_digest
            || a.digest()? != self.claims.assessment_digest
            || a.coverage.cpu != Coverage::Verified
            || a.coverage.boot != Coverage::Verified
            || a.coverage.accelerator != Coverage::Verified
            || a.coverage.attachment == Coverage::Contradicted
            || a.previous == Some(self.claims.id)
            || a.admission == Some(self.claims.id)
        {
            return Err("unauthorized compute assessment");
        }
        let ttl = match (ctx.purpose, a.admission) {
            (Purpose::RuntimeAdmission, None) => 600_000,
            (Purpose::ServeSession, Some(_)) => 120_000,
            _ => return Err("unbound admission"),
        };
        if self.claims.not_after_ms - self.claims.issued_at_ms > ttl
            || ctx.expires_at_ms - self.claims.issued_at_ms > 120_000
        {
            return Err("excessive validity interval");
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::verifier::compute::context::tests::fixture;
    use ed25519_dalek::{Signer, SigningKey};

    #[test]
    fn authenticated_grant_cannot_change_scope_or_retain_a_revoked_generation() {
        let ctx = fixture();
        let key = SigningKey::from_bytes(&[5; 32]);
        let now = ctx.expires_at_ms - 100;
        let a = Assessment {
            permission: Permission::Allow,
            policy_version: super::super::POLICY_VERSION.into(),
            tcb: Tcb::UpToDate,
            advisories: vec![],
            warnings: vec!["GPU_PHYSICAL_BINDING_UNKNOWN".into()],
            coverage: EvidenceCoverage {
                cpu: Coverage::Verified,
                boot: Coverage::Verified,
                accelerator: Coverage::Verified,
                attachment: Coverage::Unknown,
            },
            profile_digest: [5; 32],
            findings_digest: [6; 32],
            previous: None,
            admission: Some([7; 16]),
        };
        let current = CurrentResult {
            id: [8; 16],
            revocation_generation: 3,
            deadline_ms: now + 150_000,
        };
        let claims = ResultClaims {
            id: current.id,
            revocation_generation: 3,
            issued_at_ms: now,
            not_after_ms: now + 120_000,
            evidence_digest: [4; 32],
            assessment_digest: a.digest().unwrap(),
        };
        let check =
            |assignment: &Context, c: &ResultClaims, facts: &Assessment, live: &CurrentResult| {
                let signature = key.sign(&c.signing_input(&ctx).unwrap()).to_bytes();
                Receipt {
                    claims: c,
                    assessment: facts,
                    signature: &signature,
                }
                .verify_default(
                    assignment,
                    live,
                    a.profile_digest,
                    &key.verifying_key(),
                    now,
                )
            };
        check(&ctx, &claims, &a, &current).unwrap();
        for altered in [
            Assessment {
                policy_version: "retired".into(),
                ..a.clone()
            },
            Assessment {
                warnings: vec![],
                ..a.clone()
            },
            Assessment {
                tcb: Tcb::OutOfDate,
                ..a.clone()
            },
        ] {
            assert!(altered.digest().is_err());
            assert!(check(&ctx, &claims, &altered, &current).is_err());
        }
        let mut changed = a.clone();
        changed.advisories.push("NEW-ID".into());
        assert!(check(&ctx, &claims, &changed, &current).is_err());
        let other = Context {
            archive_digest: [33; 32],
            ..ctx.clone()
        };
        assert!(check(&other, &claims, &a, &current).is_err());
        let newer = CurrentResult {
            revocation_generation: 4,
            ..current
        };
        assert!(check(&ctx, &claims, &a, &newer).is_err());
        let longer = ResultClaims {
            not_after_ms: now + 120_001,
            ..claims
        };
        assert!(check(&ctx, &longer, &a, &current).is_err());
        for changed in [
            Assessment {
                permission: Permission::Deny,
                ..a.clone()
            },
            Assessment {
                profile_digest: [9; 32],
                ..a.clone()
            },
            Assessment {
                admission: None,
                ..a.clone()
            },
            Assessment {
                previous: Some(current.id),
                ..a.clone()
            },
            Assessment {
                coverage: EvidenceCoverage {
                    attachment: Coverage::Contradicted,
                    ..a.coverage
                },
                ..a.clone()
            },
            Assessment {
                coverage: EvidenceCoverage {
                    cpu: Coverage::Unknown,
                    ..a.coverage
                },
                ..a.clone()
            },
        ] {
            assert!(check(&ctx, &claims, &changed, &current).is_err());
            if let Ok(assessment_digest) = changed.digest() {
                let signed = ResultClaims {
                    assessment_digest,
                    ..claims
                };
                assert!(check(&ctx, &signed, &changed, &current).is_err());
            } else {
                assert!(expected_warnings(changed.tcb, changed.coverage).is_err());
            }
        }
    }
}
