//! Reconstruct the v1 challenge from independently authenticated state.
use super::{Binding, CONTEXT_DOMAIN};
use crate::{
    app_profile::jcs,
    verifier::{ActrStateRef, hash_bytes},
};
use serde_json::json;
use uuid::Uuid;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Purpose {
    RuntimeAdmission,
    ServeSession,
}

impl Purpose {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::RuntimeAdmission => "runtime-admission",
            Self::ServeSession => "serve-session",
        }
    }
}

/// Expected inputs to a single challenge. Take the challenge ID, nonce and
/// expiry from the issuer's authenticated challenge. Resolve the other fields
/// from current registration, assignment, policy and endpoint state.
///
/// The caller owns challenge consumption, signature checks and lifetime policy.
/// Never construct this expectation by copying a submitted context.
#[derive(Clone)]
pub struct Context {
    pub challenge_id: [u8; 16],
    pub nonce: [u8; 32],
    pub realm: String,
    pub subject: ActrStateRef,
    pub actr_key_digest: [u8; 32],
    pub instance_id: Uuid,
    pub service_id: Uuid,
    pub deployment_revision: u64,
    pub lease_generation: u64,
    pub profile_sequence: u64,
    pub policy_digest: [u8; 32],
    pub deployment_digest: [u8; 32],
    pub reference_digest: [u8; 32],
    pub launch_digest: [u8; 32],
    pub audience: String,
    pub purpose: Purpose,
    pub model_digest: [u8; 32],
    pub archive_digest: [u8; 32],
    pub recipient_key_digest: [u8; 32],
    pub channel_digest: [u8; 32],
    pub expires_at_ms: u64,
}

impl Context {
    /// Commit the purpose and both artifact digests in the v1 order.
    pub fn scope_digest(&self) -> [u8; 32] {
        let scope = json!([
            self.purpose.as_str(),
            hex::encode(self.model_digest),
            hex::encode(self.archive_digest),
        ]);
        hash_bytes(jcs(&scope).as_bytes())
    }

    fn validated(&self) -> Result<([String; 24], Binding), &'static str> {
        if self.instance_id.is_nil() || self.service_id.is_nil() {
            return Err("missing launch identity");
        }
        if self.actr_key_digest == [0; 32]
            || self.recipient_key_digest == [0; 32]
            || self.channel_digest == [0; 32]
        {
            return Err("missing endpoint binding");
        }
        if self.subject.actr_state_digest.len() != 32 {
            return Err("invalid state digest");
        }
        let fields = [
            CONTEXT_DOMAIN.to_owned(),
            hex::encode(self.challenge_id),
            hex::encode(self.nonce),
            self.realm.clone(),
            self.subject.actr_id.clone(),
            self.subject.principal_id.clone(),
            self.subject.revision.to_string(),
            hex::encode(&self.subject.actr_state_digest),
            hex::encode(self.actr_key_digest),
            self.instance_id.to_string(),
            self.service_id.to_string(),
            self.deployment_revision.to_string(),
            self.lease_generation.to_string(),
            self.profile_sequence.to_string(),
            hex::encode(self.policy_digest),
            hex::encode(self.deployment_digest),
            hex::encode(self.reference_digest),
            hex::encode(self.launch_digest),
            self.audience.clone(),
            self.purpose.as_str().to_owned(),
            hex::encode(self.scope_digest()),
            hex::encode(self.recipient_key_digest),
            hex::encode(self.channel_digest),
            self.expires_at_ms.to_string(),
        ];
        let binding = Binding::parse(&fields)?;
        Ok((fields, binding))
    }

    /// Construct the canonical v1 fields for issuance.
    pub fn fields(&self) -> Result<[String; 24], &'static str> {
        self.validated().map(|(fields, _)| fields)
    }

    fn verify_if(
        &self,
        now_ms: u64,
        matches: impl FnOnce(&[String; 24]) -> bool,
    ) -> Result<Binding, &'static str> {
        if now_ms >= self.expires_at_ms {
            return Err("expired compute challenge");
        }
        let (expected, binding) = self.validated()?;
        if !matches(&expected) {
            return Err("unexpected compute context");
        }
        Ok(binding)
    }

    /// Match the decoded fields of an authenticated envelope at the verifier's time.
    pub fn verify(&self, fields: &[String; 24], now_ms: u64) -> Result<Binding, &'static str> {
        self.verify_if(now_ms, |expected| fields == expected)
    }

    /// Require the exact canonical standalone context, including its JSON encoding.
    pub fn verify_bytes(&self, wire: &[u8], now_ms: u64) -> Result<Binding, &'static str> {
        self.verify_if(now_ms, |expected| wire == jcs(&json!(expected)).as_bytes())
    }
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use crate::verifier::compute::tests::{CONTEXT, NONCE, wire_fields};
    use serde_json::Value;

    pub(in crate::verifier::compute) fn fixture() -> Context {
        Context {
            challenge_id: [1; 16],
            nonce: [2; 32],
            realm: "fixture@example.test".into(),
            subject: ActrStateRef {
                actr_id: "1.fixture@example.test".into(),
                principal_id: "ab".repeat(32),
                revision: 12,
                actr_state_digest: vec![7; 32].into(),
            },
            actr_key_digest: [8; 32],
            instance_id: Uuid::from_u128(1),
            service_id: Uuid::from_u128(2),
            deployment_revision: 27,
            lease_generation: 9,
            profile_sequence: 7,
            policy_digest: [14; 32],
            deployment_digest: [15; 32],
            reference_digest: [16; 32],
            launch_digest: [17; 32],
            audience: "client.example.test".into(),
            purpose: Purpose::ServeSession,
            model_digest: [20; 32],
            archive_digest: [21; 32],
            recipient_key_digest: [22; 32],
            channel_digest: [23; 32],
            expires_at_ms: 1_800_000_000_000,
        }
    }

    #[test]
    fn canonical_context_matches_the_synthetic_vector_until_expiry() {
        let context = fixture();
        let fields = context.fields().unwrap();
        let expected = wire_fields();
        assert_eq!(fields, expected);
        let wire = serde_json::to_string(&expected).unwrap();
        assert_eq!(jcs(&json!(fields)), wire);
        let now = context.expires_at_ms - 1;
        let parsed = context.verify(&fields, now).unwrap();
        let raw = context.verify_bytes(wire.as_bytes(), now).unwrap();
        assert_eq!(hex::encode(raw.context), CONTEXT);
        assert_eq!(hex::encode(parsed.gpu_nonce), NONCE);
        assert_eq!(raw.context, parsed.context);
        assert!(context.verify(&fields, now + 1).is_err());
        assert!(context.verify_bytes(wire.as_bytes(), now + 1).is_err());
        assert!(context.verify(&fields, u64::MAX).is_err());
        for noncanonical in [
            format!("{wire}\n"),
            wire.replace('/', "\\/"),
            serde_json::to_string_pretty(&expected).unwrap(),
        ] {
            assert_eq!(
                serde_json::from_str::<Value>(&noncanonical).unwrap(),
                json!(expected)
            );
            assert!(context.verify_bytes(noncanonical.as_bytes(), now).is_err());
        }
    }

    #[test]
    fn current_authorities_must_match_each_field_even_for_well_formed_substitutions() {
        let context = fixture();
        let fields = context.fields().unwrap();
        let now = context.expires_at_ms - 1;
        for i in 0..24 {
            let mut submitted = fields.clone();
            submitted[i] = match i {
                0 => "actrium/compute-context/2".to_owned(),
                1 => "ff".repeat(16),
                3 => "other@example.test".to_owned(),
                4 => "2.fixture@example.test".to_owned(),
                6 | 11 | 12 | 13 | 23 => (fields[i].parse::<u64>().unwrap() + 1).to_string(),
                9 => fields[10].clone(),
                10 => fields[9].clone(),
                18 => "other.example.test".to_owned(),
                19 => "runtime-admission".to_owned(),
                _ => "ff".repeat(32),
            };
            assert!(
                context.verify(&submitted, now).is_err(),
                "accepted field {i}"
            );
            assert!(
                context
                    .verify_bytes(jcs(&json!(submitted)).as_bytes(), now)
                    .is_err()
            );
        }
        let mut swapped = fields.clone();
        swapped.swap(11, 12);
        assert!(context.verify(&swapped, now).is_err());
        swapped = fields.clone();
        swapped.swap(21, 22);
        assert!(context.verify(&swapped, now).is_err());
    }

    #[test]
    fn purpose_and_artifacts_are_recomputed_from_authorized_inputs() {
        let original = fixture();
        let fields = original.fields().unwrap();
        for other in [
            Context {
                purpose: Purpose::RuntimeAdmission,
                ..original.clone()
            },
            Context {
                model_digest: [42; 32],
                ..original.clone()
            },
            Context {
                archive_digest: [42; 32],
                ..original.clone()
            },
        ] {
            assert_ne!(original.scope_digest(), other.scope_digest());
            let current = other.fields().unwrap();
            assert!(other.verify(&current, 1).is_ok());
            assert!(other.verify(&fields, 1).is_err());
            assert!(original.verify(&current, 1).is_err());
        }
    }

    #[test]
    fn malformed_authority_state_cannot_issue_a_context() {
        let invalid: &[fn(&mut Context)] = &[
            |c| c.subject.actr_state_digest = vec![0; 31].into(),
            |c| c.subject.revision = 0,
            |c| c.subject.principal_id.make_ascii_uppercase(),
            |c| c.realm = "other@example.test".into(),
            |c| c.subject.actr_id.insert(0, '0'),
            |c| c.instance_id = Uuid::nil(),
            |c| c.service_id = Uuid::nil(),
            |c| c.profile_sequence = 0,
            |c| c.lease_generation = 0,
            |c| c.deployment_revision = 0,
            |c| c.actr_key_digest = [0; 32],
            |c| c.recipient_key_digest = [0; 32],
            |c| c.channel_digest = [0; 32],
            |c| c.audience.clear(),
            |c| c.expires_at_ms = 0,
        ];
        let valid = fixture();
        for mutate in invalid {
            let mut context = valid.clone();
            mutate(&mut context);
            assert!(context.fields().is_err());
        }
    }
}
