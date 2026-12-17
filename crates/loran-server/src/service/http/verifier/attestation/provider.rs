//! Hardware appraisal is evidence-only. Loran selects the authenticated
//! placement and baseline and decides which data may enter a live session.
use actr_protocol::verifier::{
    compute::{
        Binding, POLICY_VERSION,
        context::{Context, Purpose},
        evidence::{EvidenceCoverage, EvidenceEnvelope, EvidenceProfile},
        receipt::{Permission, check_advisories, expected_warnings},
    },
    decode_digest, hash_bytes, hash_json, now_ms,
};
use loran_asp::protocol::local::VerifiedRelease;
use serde_json::json;
use std::{fmt::Debug, time::Duration};
use tokio::time::{Instant, timeout_at};
use uuid::Uuid;

pub use actr_protocol::verifier::compute::receipt::Tcb;

#[derive(Debug, Clone, Copy, Eq, PartialEq, thiserror::Error)]
pub enum ProviderError {
    #[error("malformed or unauthenticated hardware evidence")]
    InvalidEvidence,
    #[error("unsupported hardware evidence profile")]
    Unsupported,
    #[error("current revocation or endorsement checks unavailable")]
    CollateralUnavailable,
    #[error("hardware appraisal deadline exceeded")]
    Timeout,
    #[error("hardware provider unavailable")]
    Unavailable,
    #[error("appraisal does not match challenge or approved references")]
    Mismatch,
    #[error("hardware policy denies this use")]
    Denied,
}

/// Raw evidence cannot be formatted for logging or choose its verifier.
pub struct AppraiseRequest<'a> {
    pub request_id: [u8; 16],
    pub profile: &'a EvidenceProfile,
    pub binding: &'a Binding,
    pub envelope: &'a EvidenceEnvelope,
    pub report_data: [u8; 64],
    pub now_ms: u64,
    pub deadline: Instant,
}

/// Only return values authenticated by the selected vendor procedure. An
/// implementation must never copy expected bindings into unverified claims.
#[async_trait::async_trait]
pub trait AttestationProvider: Send + Sync + Debug {
    async fn appraise(&self, request: AppraiseRequest<'_>) -> Result<HardwareFacts, ProviderError>;
}

#[derive(Clone, Eq, PartialEq)]
pub struct Measurements {
    pub launch: [u8; 32],
    pub device: [u8; 32],
    pub model: String,
    pub driver: String,
    pub firmware: String,
}

/// Normalize the approved TDX launch separately from the independently
/// pinned CCEL digest. The private adapter verifies replay against the quote.
pub fn launch_digest(
    mrtd: &str,
    rtmrs: &[String; 4],
    service_td: Option<&str>,
) -> Result<[u8; 32], ProviderError> {
    let canonical = |value: &str| {
        value.len() == 96
            && value
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    };
    let measured = |value: &str| canonical(value) && value.bytes().any(|b| b != b'0');
    if !measured(mrtd)
        || !rtmrs.iter().all(|v| canonical(v))
        || !rtmrs.iter().any(|v| measured(v))
        || service_td.is_some_and(|v| !measured(v))
    {
        return Err(ProviderError::InvalidEvidence);
    }
    Ok(hash_json(
        "actrium/tdx-launch/1",
        json!([mrtd, rtmrs, service_td]),
    ))
}

/// This is an in-process return type, never deserialized from a worker.
pub struct HardwareFacts {
    pub request_id: [u8; 16],
    pub profile_digest: [u8; 32],
    pub report_data: [u8; 64],
    pub accelerator_nonce: [u8; 32],
    pub cpu_digest: [u8; 32],
    pub boot_digest: [u8; 32],
    pub accelerator_digest: [u8; 32],
    pub boot_events: usize,
    pub measurements: Measurements,
    pub tcb: Tcb,
    pub advisories: Vec<String>,
    pub coverage: EvidenceCoverage,
    pub cpu_collateral_expires_ms: u64,
    pub accelerator_collateral_expires_ms: Option<u64>,
    /// All required device, VBIOS and driver chains passed a fresh OCSP check.
    pub accelerator_revocation_checked: bool,
}

/// Construct from live ASP state, the current signed App Profile, approved
/// hardware references and independently pinned deployment configuration.
/// The signed release digest includes the Service and its RPC contract.
#[derive(Clone)]
pub struct Policy {
    pub pool_id: Uuid,
    pub realm: String,
    pub service_id: Uuid,
    pub profile_sequence: u64,
    pub deployment_digest: [u8; 32],
    pub release_digest: [u8; 32],
    pub profile: EvidenceProfile,
    pub measurements: Measurements,
    pub boot_digest: [u8; 32],
    pub allow_unknown_accelerator_expiry: bool,
}

pub struct Evaluation {
    pub facts: HardwareFacts,
    pub permission: Permission,
    pub expires_ms: u64,
    pub findings_digest: [u8; 32],
    pub warnings: Vec<String>,
}

impl Policy {
    /// Freeze the selected rule and its exact scope in the signed challenge.
    pub fn digest(&self) -> [u8; 32] {
        let m = &self.measurements;
        hash_json(
            "actrium/compute-policy/1",
            json!([
                POLICY_VERSION,
                self.pool_id,
                self.realm,
                self.service_id,
                self.profile_sequence.to_string(),
                hex::encode(self.deployment_digest),
                hex::encode(self.release_digest),
                self.profile,
                hex::encode(m.launch),
                hex::encode(self.boot_digest),
                hex::encode(m.device),
                m.model,
                m.driver,
                m.firmware,
                self.allow_unknown_accelerator_expiry,
            ]),
        )
    }

    fn check_scope(
        &self,
        release: &VerifiedRelease<'_>,
        ctx: &Context,
        now: u64,
    ) -> Result<[u8; 32], ProviderError> {
        let p = &self.profile;
        let profile = p.digest().map_err(|_| ProviderError::Unsupported)?;
        // The approved release, signed challenge and provider all select
        // the exact profile. Never dispatch by attacker-controlled evidence.
        let m = &self.measurements;
        let r = release.release();
        if r.policy != POLICY_VERSION
            || !r.public_only
            || r.pool_id != self.pool_id
            || r.service_id != self.service_id
            || !(r.issued_ms..r.expires_ms).contains(&now)
            || r.digest().map_err(|_| ProviderError::Denied)? != self.release_digest
            || decode_digest(&r.hardware_profile_sha256) != Some(profile)
            || self.realm.split_once('@').map(|(_, d)| d) != Some(r.audience.as_str())
            || self.realm != ctx.realm
            || ctx.challenge_id == [0; 16]
            || self.service_id != ctx.service_id
            || self.profile_sequence != ctx.profile_sequence
            || self.deployment_digest != ctx.deployment_digest
            || self.digest() != ctx.policy_digest
            || decode_digest(&r.package.service.sha256) != Some(ctx.archive_digest)
            || decode_digest(&r.model_sha256) != Some(ctx.model_digest)
            || decode_digest(&p.reference_digest) != Some(ctx.reference_digest)
            || m.launch == [0; 32]
            || m.device == [0; 32]
            || self.boot_digest == [0; 32]
            || [&m.model, &m.driver, &m.firmware].iter().any(|s| {
                s.is_empty()
                    || s.len() > 1024
                    || s.trim() != s.as_str()
                    || s.chars().any(char::is_control)
            })
        {
            return Err(ProviderError::Denied);
        }
        Ok(profile)
    }

    /// Call after atomically reserving the challenge and verifying the
    /// launcher signature over the frame digest. Never cache an admission.
    /// Intersect the returned expiry with all live assignment, identity, parent
    /// and policy deadlines, and recheck the ledger before and after signing.
    pub async fn evaluate(
        &self,
        provider: Option<&dyn AttestationProvider>,
        release: &VerifiedRelease<'_>,
        ctx: &Context,
        frame: &[u8],
        signed_commitment: [u8; 32],
    ) -> Result<Evaluation, ProviderError> {
        let provider = provider.ok_or(ProviderError::Unavailable)?;
        let start = Instant::now();
        let now = now_ms();
        let profile = self.check_scope(release, ctx, now)?;
        let end = ctx.expires_at_ms.min(release.release().expires_ms);
        if end <= now || ctx.expires_at_ms - now > 120_000 {
            return Err(ProviderError::Timeout);
        }
        let deadline = start + Duration::from_millis((end - now).min(95_000));
        let binding = Binding::parse(&ctx.fields().map_err(|_| ProviderError::Mismatch)?)
            .map_err(|_| ProviderError::Mismatch)?;
        let envelope = EvidenceEnvelope::decode_bound(
            frame,
            &self.profile,
            binding.context,
            signed_commitment,
        )
        .map_err(|_| ProviderError::InvalidEvidence)?;
        let boot_digest = hash_bytes(envelope.boot_log());
        if boot_digest != self.boot_digest {
            return Err(ProviderError::Mismatch);
        }
        let report_data = binding.report_data(envelope.accelerator_report());
        let request = AppraiseRequest {
            request_id: ctx.challenge_id,
            profile: &self.profile,
            binding: &binding,
            envelope: &envelope,
            report_data,
            now_ms: now,
            deadline,
        };
        let facts = timeout_at(deadline, provider.appraise(request))
            .await
            .map_err(|_| ProviderError::Timeout)??;
        let finished = now_ms();
        if Instant::now() >= deadline || finished < now || finished >= end {
            return Err(ProviderError::Timeout);
        }
        if facts.request_id != ctx.challenge_id
            || facts.profile_digest != profile
            || facts.report_data != report_data
            || facts.accelerator_nonce != binding.gpu_nonce
            || facts.cpu_digest != hash_bytes(envelope.cpu_report())
            || facts.boot_digest != boot_digest
            || facts.accelerator_digest != hash_bytes(envelope.accelerator_report())
            || facts.measurements != self.measurements
            || !(1..=1024).contains(&facts.boot_events)
        {
            return Err(ProviderError::Mismatch);
        }
        self.decide(facts, ctx, release.release().expires_ms, finished)
    }

    fn decide(
        &self,
        facts: HardwareFacts,
        ctx: &Context,
        release_expiry: u64,
        now: u64,
    ) -> Result<Evaluation, ProviderError> {
        let c = facts.coverage;
        let warnings = expected_warnings(facts.tcb, c).map_err(|_| ProviderError::Denied)?;
        check_advisories(&facts.advisories).map_err(|_| ProviderError::InvalidEvidence)?;
        let ttl = match ctx.purpose {
            Purpose::RuntimeAdmission => 600_000,
            Purpose::ServeSession => 120_000,
        };
        let mut expires_ms = now
            .saturating_add(ttl)
            .min(release_expiry)
            .min(facts.cpu_collateral_expires_ms);
        if !facts.accelerator_revocation_checked {
            return Err(ProviderError::CollateralUnavailable);
        }
        match facts.accelerator_collateral_expires_ms {
            Some(expiry) => expires_ms = expires_ms.min(expiry),
            // This independently configured, profile-specific exception never
            // bypasses certificate or revocation checks.
            None if self.allow_unknown_accelerator_expiry => {}
            None => return Err(ProviderError::CollateralUnavailable),
        }
        if expires_ms <= now {
            return Err(ProviderError::CollateralUnavailable);
        }
        let findings_digest = hash_json(
            "actrium/compute-hardware-findings/1",
            json!([
                POLICY_VERSION,
                Permission::Allow,
                hex::encode(ctx.policy_digest),
                hex::encode(facts.profile_digest),
                facts.tcb.as_str(),
                facts.advisories,
                c,
                facts.boot_events,
                warnings,
                hex::encode(facts.cpu_digest),
                hex::encode(facts.boot_digest),
                hex::encode(facts.accelerator_digest),
                facts.cpu_collateral_expires_ms.to_string(),
                facts
                    .accelerator_collateral_expires_ms
                    .map(|v| v.to_string()),
                facts.accelerator_revocation_checked,
            ]),
        );
        Ok(Evaluation {
            facts,
            permission: Permission::Allow,
            expires_ms,
            findings_digest,
            warnings,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use actr_protocol::verifier::compute::evidence::Coverage;
    const TEST: &str = "provider.example";
    const OBSERVED: [&str; 3] = ["ADVISORY-1", "ADVISORY-2", "ADVISORY-3"];
    use actr_protocol::verifier::{ActrStateRef, principal_id};
    use base64::{Engine, engine::general_purpose::STANDARD};
    use ed25519_dalek::SigningKey;
    use loran_asp::protocol::{
        Artifact, Package, Resources,
        local::{Release, SignedRelease},
    };

    fn measurements() -> Measurements {
        Measurements {
            launch: launch_digest(
                &"ab".repeat(48),
                &std::array::from_fn(|_| "ac".repeat(48)),
                Some(&"ba".repeat(48)),
            )
            .unwrap(),
            device: [9; 32],
            model: "accelerator-a".into(),
            driver: "driver-a".into(),
            firmware: "firmware-a".into(),
        }
    }

    fn operator() -> SigningKey {
        SigningKey::from_bytes(&[19; 32])
    }
    fn fixture() -> (Policy, Context, SignedRelease) {
        let publisher = SigningKey::from_bytes(&[20; 32]).verifying_key().to_bytes();
        let artifact = |name: &str, sha: [u8; 32]| Artifact {
            public_key: STANDARD.encode(publisher),
            key_id: actr_pack::compute_key_id(&publisher),
            actor_type: format!("example.org/{name}@0.1.0"),
            sha256: hex::encode(sha),
        };
        let profile = EvidenceProfile {
            infrastructure: "example/cpu-accelerator".into(),
            cpu_provider: "example/tee".into(),
            cpu_format: "dcap/tdx-quote/1".into(),
            boot_format: "edk2/ccel-sha384/1".into(),
            accelerator_provider: "example/accelerator".into(),
            accelerator_format: "example/report/1".into(),
            accelerator_count: 1,
            reference_digest: hex::encode([3; 32]),
        };
        let now = now_ms();
        let release = Release {
            audience: TEST.into(),
            pool_id: Uuid::from_u128(4),
            service_id: Uuid::from_u128(5),
            issued_ms: now - 1000,
            expires_ms: now + 300_000,
            policy: POLICY_VERSION.into(),
            public_only: true,
            package: Package {
                name: "demo".into(),
                profile: "actr.container/1".into(),
                service: artifact("model", [4; 32]),
                front: None,
                publisher_id: None,
            },
            size: 50,
            resources: Resources {
                cpu_millis: 1,
                memory_bytes: 1,
                storage_bytes: 100,
            },
            manifest_sha256: hex::encode([6; 32]),
            oci_sha256: hex::encode([7; 32]),
            rpc_sha256: hex::encode([9; 32]),
            caller_type: "example.org/client@1.0.0".into(),
            model_sha256: hex::encode([8; 32]),
            hardware_profile_sha256: hex::encode(profile.digest().unwrap()),
        };
        let policy = Policy {
            pool_id: release.pool_id,
            realm: format!("k7m2q9xh@{TEST}"),
            service_id: Uuid::from_u128(5),
            profile_sequence: 7,
            deployment_digest: [9; 32],
            release_digest: release.digest().unwrap(),
            profile,
            measurements: measurements(),
            boot_digest: hash_bytes(b"log"),
            allow_unknown_accelerator_expiry: true,
        };
        let context = Context {
            challenge_id: [10; 16],
            nonce: [11; 32],
            realm: policy.realm.clone(),
            subject: ActrStateRef {
                actr_id: format!("2af01.{}", policy.realm),
                principal_id: principal_id(&policy.realm, "test"),
                revision: 3,
                actr_state_digest: vec![12; 32].into(),
            },
            actr_key_digest: [13; 32],
            instance_id: Uuid::from_u128(6),
            service_id: policy.service_id,
            deployment_revision: 4,
            lease_generation: 5,
            profile_sequence: policy.profile_sequence,
            policy_digest: policy.digest(),
            deployment_digest: policy.deployment_digest,
            reference_digest: [3; 32],
            launch_digest: [14; 32],
            audience: "client.test".into(),
            purpose: Purpose::ServeSession,
            model_digest: [8; 32],
            archive_digest: [4; 32],
            recipient_key_digest: [15; 32],
            channel_digest: [16; 32],
            expires_at_ms: now + 60_000,
        };
        (policy, context, release.sign(&operator()).unwrap())
    }
    fn wire(policy: &Policy, ctx: &Context) -> EvidenceEnvelope {
        let b = Binding::parse(&ctx.fields().unwrap()).unwrap();
        EvidenceEnvelope::new(&policy.profile, b.context, b"cpu", b"log", b"accel").unwrap()
    }
    #[derive(Debug)]
    struct FixtureProvider(fn(&mut HardwareFacts));
    #[async_trait::async_trait]
    impl AttestationProvider for FixtureProvider {
        async fn appraise(&self, r: AppraiseRequest<'_>) -> Result<HardwareFacts, ProviderError> {
            assert!(r.deadline > Instant::now());
            let mut facts = HardwareFacts {
                request_id: r.request_id,
                profile_digest: r.profile.digest().unwrap(),
                report_data: r.report_data,
                accelerator_nonce: r.binding.gpu_nonce,
                cpu_digest: hash_bytes(r.envelope.cpu_report()),
                boot_digest: hash_bytes(r.envelope.boot_log()),
                accelerator_digest: hash_bytes(r.envelope.accelerator_report()),
                boot_events: 14,
                measurements: measurements(),
                tcb: Tcb::OutOfDate,
                advisories: OBSERVED.iter().map(ToString::to_string).collect(),
                coverage: EvidenceCoverage {
                    cpu: Coverage::Verified,
                    boot: Coverage::Verified,
                    accelerator: Coverage::Verified,
                    attachment: Coverage::Unknown,
                },
                cpu_collateral_expires_ms: r.now_ms + 1_000_000,
                accelerator_collateral_expires_ms: None,
                accelerator_revocation_checked: true,
            };
            (self.0)(&mut facts);
            Ok(facts)
        }
    }
    async fn check(
        policy: &Policy,
        ctx: &Context,
        release: &SignedRelease,
        change: fn(&mut HardwareFacts),
    ) -> Result<Evaluation, ProviderError> {
        let grant = release
            .verify(
                &operator().verifying_key(),
                release.release.pool_id,
                &release.release.audience,
                now_ms(),
            )
            .unwrap();
        let frame = wire(policy, ctx);
        policy
            .evaluate(
                Some(&FixtureProvider(change)),
                &grant,
                ctx,
                frame.encode(),
                frame.digest(),
            )
            .await
    }

    #[test]
    fn launch_pin_binds_every_measurement() {
        let mrtd = "ab".repeat(48);
        let service = "ba".repeat(48);
        let rtmrs = std::array::from_fn(|_| "ac".repeat(48));
        let expected = measurements().launch;
        assert_ne!(launch_digest(&mrtd, &rtmrs, None).unwrap(), expected);
        for i in 0..4 {
            let mut changed = rtmrs.clone();
            changed[i] = "00".repeat(48);
            assert_ne!(
                launch_digest(&mrtd, &changed, Some(&service)).unwrap(),
                expected
            );
        }
        assert!(launch_digest(&"00".repeat(48), &rtmrs, None).is_err());
        assert!(launch_digest(&mrtd, &rtmrs, Some(&service.to_uppercase())).is_err());
    }

    #[tokio::test]
    async fn default_v1_binds_the_exact_observations_and_shortens_validity() {
        let (mut p, mut ctx, r) = fixture();
        let e = check(&p, &ctx, &r, |_| {}).await.unwrap();
        assert_eq!(e.permission, Permission::Allow);
        assert!(e.expires_ms <= now_ms() + 120_000);
        assert_eq!(e.facts.advisories, OBSERVED);
        assert_eq!(
            e.warnings,
            ["CPU_TCB_OUT_OF_DATE", "GPU_PHYSICAL_BINDING_UNKNOWN"]
        );
        let second = check(&p, &ctx, &r, |f| {
            f.advisories.truncate(1);
            f.cpu_collateral_expires_ms = now_ms() + 5000;
        })
        .await
        .unwrap();
        assert_ne!(e.findings_digest, second.findings_digest);
        assert_eq!(second.expires_ms, second.facts.cpu_collateral_expires_ms);
        ctx.purpose = Purpose::RuntimeAdmission;
        ctx.audience = "verifier.test".into();
        let runtime = check(&p, &ctx, &r, |_| {}).await.unwrap();
        assert_eq!(runtime.expires_ms, r.release.expires_ms);
        p.allow_unknown_accelerator_expiry = false;
        assert_ne!(p.digest(), ctx.policy_digest);
        ctx.policy_digest = p.digest();
        assert!(matches!(
            check(&p, &ctx, &r, |_| {}).await,
            Err(ProviderError::CollateralUnavailable)
        ));
        let current = check(&p, &ctx, &r, |f| {
            f.tcb = Tcb::UpToDate;
            f.advisories.clear();
            f.accelerator_collateral_expires_ms = Some(now_ms() + 1000);
        })
        .await
        .unwrap();
        assert_eq!(current.permission, Permission::Allow);
        assert_eq!(
            Some(current.expires_ms),
            current.facts.accelerator_collateral_expires_ms
        );
        assert_eq!(current.warnings, ["GPU_PHYSICAL_BINDING_UNKNOWN"]);
    }

    #[tokio::test]
    async fn all_supported_combinations_preserve_novel_advisories() {
        let (p, ctx, r) = fixture();
        type Change = fn(&mut HardwareFacts);
        for (change, warnings) in [
            (
                (|f: &mut HardwareFacts| {
                    f.tcb = Tcb::UpToDate;
                    f.coverage.attachment = Coverage::Verified;
                }) as Change,
                vec![],
            ),
            (
                (|f: &mut HardwareFacts| f.tcb = Tcb::UpToDate) as Change,
                vec!["GPU_PHYSICAL_BINDING_UNKNOWN"],
            ),
            (
                (|f: &mut HardwareFacts| f.coverage.attachment = Coverage::Verified) as Change,
                vec!["CPU_TCB_OUT_OF_DATE"],
            ),
            (
                (|_: &mut HardwareFacts| {}) as Change,
                vec!["CPU_TCB_OUT_OF_DATE", "GPU_PHYSICAL_BINDING_UNKNOWN"],
            ),
        ] {
            let decision = check(&p, &ctx, &r, change).await.unwrap();
            assert_eq!(decision.permission, Permission::Allow);
            assert_eq!(decision.warnings, warnings);
        }
        let decision = check(&p, &ctx, &r, |f| {
            f.advisories = vec!["NEW-UNLISTED-ADVISORY".into()]
        })
        .await
        .unwrap();
        assert_eq!(decision.facts.advisories, ["NEW-UNLISTED-ADVISORY"]);
        assert_eq!(decision.permission, Permission::Allow);
    }

    #[tokio::test]
    async fn never_accept_an_unverified_or_conflicting_provider_observation() {
        let (p, ctx, r) = fixture();
        let mutations: &[fn(&mut HardwareFacts)] = &[
            |f| f.request_id[0] ^= 1,
            |f| f.profile_digest[0] ^= 1,
            |f| f.report_data[63] ^= 1,
            |f| f.accelerator_nonce[0] ^= 1,
            |f| f.cpu_digest[0] ^= 1,
            |f| f.boot_digest[0] ^= 1,
            |f| f.accelerator_digest[0] ^= 1,
            |f| f.boot_events = 0,
            |f| f.measurements.launch[0] ^= 1,
            |f| f.measurements.device[0] ^= 1,
            |f| f.measurements.model = "other".into(),
            |f| f.measurements.driver.push('x'),
            |f| f.measurements.firmware.push('x'),
            |f| f.coverage.cpu = Coverage::Unknown,
            |f| f.coverage.boot = Coverage::Contradicted,
            |f| f.coverage.accelerator = Coverage::Unknown,
            |f| f.coverage.attachment = Coverage::Contradicted,
            |f| f.cpu_collateral_expires_ms = now_ms(),
            |f| f.accelerator_collateral_expires_ms = Some(0),
            |f| f.accelerator_revocation_checked = false,
            |f| f.advisories[2] = String::new(),
            |f| f.advisories[2] = OBSERVED[0].into(),
        ];
        for (i, change) in mutations.iter().enumerate() {
            assert!(
                check(&p, &ctx, &r, *change).await.is_err(),
                "accepted mutation {i}"
            );
        }
    }

    #[tokio::test]
    async fn reject_cross_scope_use_before_provider_execution() {
        let (p, ctx, r) = fixture();
        let fail = |_: &mut HardwareFacts| panic!("unexpected appraisal");
        let mutations: &[fn(&mut Context)] = &[
            |c| c.realm = "other@unknown.example".into(),
            |c| c.challenge_id = [0; 16],
            |c| c.service_id = Uuid::from_u128(22),
            |c| c.archive_digest[0] ^= 1,
            |c| c.model_digest[0] ^= 1,
            |c| c.profile_sequence += 1,
            |c| c.reference_digest[0] ^= 1,
            |c| c.deployment_digest[0] ^= 1,
            |c| c.policy_digest[0] ^= 1,
            |c| c.expires_at_ms = now_ms(),
            |c| c.expires_at_ms = now_ms() + 300_000,
        ];
        for m in mutations {
            let mut c = ctx.clone();
            m(&mut c);
            let original = wire(&p, &ctx);
            let verified = r
                .verify(&operator().verifying_key(), p.pool_id, TEST, now_ms())
                .unwrap();
            assert!(
                p.evaluate(
                    Some(&FixtureProvider(fail)),
                    &verified,
                    &c,
                    original.encode(),
                    original.digest()
                )
                .await
                .is_err()
            );
        }
        let changed: &[fn(&mut Policy)] = &[
            |p| p.pool_id = Uuid::from_u128(99),
            |p| p.release_digest[0] ^= 1,
            |p| p.profile.cpu_provider = "other".into(),
            |p| p.profile.accelerator_format = "other".into(),
            |p| p.profile.infrastructure = "other".into(),
            |p| p.boot_digest[0] ^= 1,
        ];
        for m in changed {
            let mut other = p.clone();
            m(&mut other);
            let mut c = ctx.clone();
            c.policy_digest = other.digest();
            assert!(check(&other, &c, &r, fail).await.is_err());
        }
        let mut changed = r.release.clone();
        changed.policy = "unapproved".into();
        let changed = changed.sign(&operator()).unwrap();
        let mut p = p.clone();
        p.release_digest = changed.release.digest().unwrap();
        let mut c = ctx.clone();
        c.policy_digest = p.digest();
        assert!(check(&p, &c, &changed, fail).await.is_err());
    }

    #[tokio::test(start_paused = true)]
    async fn no_fallback_on_unsigned_bytes_missing_provider_or_timeout() {
        #[derive(Debug)]
        struct Hung;
        #[async_trait::async_trait]
        impl AttestationProvider for Hung {
            async fn appraise(
                &self,
                _: AppraiseRequest<'_>,
            ) -> Result<HardwareFacts, ProviderError> {
                std::future::pending().await
            }
        }
        let (p, ctx, r) = fixture();
        let frame = wire(&p, &ctx);
        let verified = r
            .verify(&operator().verifying_key(), p.pool_id, TEST, now_ms())
            .unwrap();
        assert!(matches!(
            p.evaluate(None, &verified, &ctx, frame.encode(), frame.digest())
                .await,
            Err(ProviderError::Unavailable)
        ));
        assert!(matches!(
            p.evaluate(Some(&Hung), &verified, &ctx, frame.encode(), [2; 32])
                .await,
            Err(ProviderError::InvalidEvidence)
        ));
        assert!(matches!(
            p.evaluate(Some(&Hung), &verified, &ctx, frame.encode(), frame.digest())
                .await,
            Err(ProviderError::Timeout)
        ));
    }
}
