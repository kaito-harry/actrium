//! Bounded transport for one challenged CPU and one accelerator.
//! The verifier selects the profile from authenticated state before parsing.
//! A well-formed envelope alone establishes no hardware claims.

use crate::{
    app_profile::jcs,
    verifier::{MAX_BODY_BYTES, decode_digest, hash_bytes, hash_json},
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize};
use serde_json::json;

const DOMAIN: &str = "actrium/compute-evidence/1";
const MAX_CPU: usize = 64 * 1024;
const MAX_BOOT: usize = 64 * 1024;
const MAX_ACCELERATOR: usize = 32 * 1024;

/// Provider and format tags identify exact, versioned adapters from policy.
/// The reference digest must also match the approved challenge reference.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct EvidenceProfile {
    pub infrastructure: String,
    pub cpu_provider: String,
    pub cpu_format: String,
    pub boot_format: String,
    pub accelerator_provider: String,
    pub accelerator_format: String,
    pub accelerator_count: u8,
    pub reference_digest: String,
}

impl EvidenceProfile {
    fn validate(&self) -> Result<(), &'static str> {
        for tag in [
            &self.infrastructure,
            &self.cpu_provider,
            &self.cpu_format,
            &self.boot_format,
            &self.accelerator_provider,
            &self.accelerator_format,
        ] {
            if !(1..=128).contains(&tag.len())
                || !tag.as_bytes()[0].is_ascii_alphanumeric()
                || !tag
                    .bytes()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || b"-._/".contains(&c))
            {
                return Err("invalid evidence profile tag");
            }
        }
        if self.accelerator_count != 1 {
            return Err("unsupported accelerator count");
        }
        if decode_digest(&self.reference_digest).is_none_or(|digest| digest == [0; 32]) {
            return Err("invalid reference digest");
        }
        Ok(())
    }

    /// Include this commitment in the signed policy or deployment before issuing a challenge.
    pub fn digest(&self) -> Result<[u8; 32], &'static str> {
        self.validate()?;
        Ok(hash_json("actrium/evidence-profile/1", json!(self)))
    }
}

/// Observations from the trusted appraisal side only. A verified pair of
/// reports cannot by itself change the attachment finding from unknown.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Coverage {
    Verified,
    Unknown,
    Contradicted,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct EvidenceCoverage {
    pub cpu: Coverage,
    pub boot: Coverage,
    pub accelerator: Coverage,
    pub attachment: Coverage,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Object {
    length: u32,
    sha256: String,
    data: String,
}

impl Object {
    fn new(bytes: &[u8], max: usize) -> Result<Self, &'static str> {
        if !(1..=max).contains(&bytes.len()) {
            return Err("invalid evidence length");
        }
        Ok(Self {
            length: bytes.len() as u32,
            sha256: hex::encode(hash_bytes(bytes)),
            data: STANDARD.encode(bytes),
        })
    }

    fn decode(&self, max: usize) -> Result<Vec<u8>, &'static str> {
        let len = self.length as usize;
        if !(1..=max).contains(&len) || self.data.len() != len.div_ceil(3) * 4 {
            return Err("invalid evidence length");
        }
        let bytes = STANDARD
            .decode(&self.data)
            .map_err(|_| "invalid evidence base64")?;
        if bytes.len() != len || decode_digest(&self.sha256) != Some(hash_bytes(&bytes)) {
            return Err("evidence length or digest mismatch");
        }
        Ok(bytes)
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Frame {
    domain: String,
    profile: EvidenceProfile,
    context: String,
    cpu_report: Object,
    boot_log: Object,
    accelerator_report: Object,
}

/// Exact vendor bytes, including the encoding and whitespace of opaque JSON.
/// Avoid Debug or unrestricted deserialization of raw vendor reports.
pub struct EvidenceEnvelope {
    encoded: Vec<u8>,
    cpu_report: Vec<u8>,
    boot_log: Vec<u8>,
    accelerator_report: Vec<u8>,
}

impl EvidenceEnvelope {
    pub fn new(
        profile: &EvidenceProfile,
        context_digest: [u8; 32],
        cpu_report: &[u8],
        boot_log: &[u8],
        accelerator_report: &[u8],
    ) -> Result<Self, &'static str> {
        profile.validate()?;
        if context_digest == [0; 32] {
            return Err("missing evidence context");
        }
        let frame = Frame {
            domain: DOMAIN.to_owned(),
            profile: profile.clone(),
            context: hex::encode(context_digest),
            cpu_report: Object::new(cpu_report, MAX_CPU)?,
            boot_log: Object::new(boot_log, MAX_BOOT)?,
            accelerator_report: Object::new(accelerator_report, MAX_ACCELERATOR)?,
        };
        let encoded = jcs(&json!(frame)).into_bytes();
        if encoded.len() > MAX_BODY_BYTES {
            return Err("oversized evidence frame");
        }
        Ok(Self {
            encoded,
            cpu_report: cpu_report.to_vec(),
            boot_log: boot_log.to_vec(),
            accelerator_report: accelerator_report.to_vec(),
        })
    }

    /// Parse the original canonical frame, rejecting mismatched selection
    /// before decoding any vendor data. Authenticate the frame digest through
    /// the launcher proof and verify vendor bindings independently.
    pub fn decode(
        input: &[u8],
        expected_profile: &EvidenceProfile,
        expected_context: [u8; 32],
    ) -> Result<Self, &'static str> {
        if input.len() > MAX_BODY_BYTES {
            return Err("oversized evidence frame");
        }
        expected_profile.validate()?;
        let frame: Frame = serde_json::from_slice(input).map_err(|_| "invalid evidence frame")?;
        if frame.domain != DOMAIN || frame.profile != *expected_profile {
            return Err("unexpected evidence profile or version");
        }
        if expected_context == [0; 32] || decode_digest(&frame.context) != Some(expected_context) {
            return Err("unexpected evidence context");
        }
        if input != jcs(&json!(frame)).as_bytes() {
            return Err("noncanonical evidence frame");
        }
        Ok(Self {
            cpu_report: frame.cpu_report.decode(MAX_CPU)?,
            boot_log: frame.boot_log.decode(MAX_BOOT)?,
            accelerator_report: frame.accelerator_report.decode(MAX_ACCELERATOR)?,
            encoded: input.to_vec(),
        })
    }

    pub fn encode(&self) -> &[u8] {
        &self.encoded
    }

    /// Use the digest from a verified launcher proof. A caller-supplied digest
    /// would allow an attacker to swap entire objects with their hashes.
    pub fn decode_bound(
        input: &[u8],
        expected_profile: &EvidenceProfile,
        expected_context: [u8; 32],
        authenticated_digest: [u8; 32],
    ) -> Result<Self, &'static str> {
        if input.len() > MAX_BODY_BYTES || hash_bytes(input) != authenticated_digest {
            return Err("evidence frame commitment mismatch");
        }
        Self::decode(input, expected_profile, expected_context)
    }

    pub fn digest(&self) -> [u8; 32] {
        hash_bytes(self.encode())
    }

    pub fn cpu_report(&self) -> &[u8] {
        &self.cpu_report
    }

    pub fn boot_log(&self) -> &[u8] {
        &self.boot_log
    }

    pub fn accelerator_report(&self) -> &[u8] {
        &self.accelerator_report
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::verifier::compute::{
        Binding,
        tests::{REPORTS, wire_fields},
    };
    use serde_json::Value;

    fn profile() -> EvidenceProfile {
        EvidenceProfile {
            infrastructure: "cloud-a".into(),
            cpu_provider: "example-cpu/1".into(),
            cpu_format: "report/1".into(),
            boot_format: "boot/1".into(),
            accelerator_provider: "example-accelerator/1".into(),
            accelerator_format: "array/1".into(),
            accelerator_count: 1,
            reference_digest: "ab".repeat(32),
        }
    }

    fn sample() -> EvidenceEnvelope {
        EvidenceEnvelope::new(&profile(), [1; 32], b"cpu", b"log", b"[]").unwrap()
    }

    #[test]
    fn preserves_original_bytes_for_the_synthetic_binding_vector() {
        let fields = wire_fields();
        let binding = Binding::parse(&fields).unwrap();
        let mut trusted = profile();
        trusted.reference_digest = fields[16].clone();
        let mut commitments = Vec::new();
        for (bytes, digest, report_data) in REPORTS {
            let original =
                EvidenceEnvelope::new(&trusted, binding.context, &[0, 255], b"log", bytes).unwrap();
            let decoded =
                EvidenceEnvelope::decode(original.encode(), &trusted, binding.context).unwrap();
            assert_eq!(decoded.cpu_report(), &[0, 255]);
            assert_eq!(decoded.boot_log(), b"log");
            assert_eq!(decoded.accelerator_report(), bytes);
            assert_eq!(decoded.digest(), original.digest());
            assert_eq!(
                hex::encode(hash_bytes(decoded.accelerator_report())),
                digest
            );
            assert_eq!(
                hex::encode(binding.report_data(decoded.accelerator_report())),
                report_data
            );
            commitments.push(decoded.digest());
        }
        assert_ne!(commitments[0], commitments[1]);
    }

    #[test]
    fn rejects_substituted_profile_and_context() {
        let frame = sample();
        let trusted = profile();
        assert!(EvidenceEnvelope::decode(frame.encode(), &trusted, [2; 32]).is_err());
        for key in [
            "infrastructure",
            "cpu_provider",
            "cpu_format",
            "boot_format",
            "accelerator_provider",
            "accelerator_format",
            "reference_digest",
        ] {
            let mut value = json!(trusted);
            value[key] = if key == "reference_digest" {
                json!("cd".repeat(32))
            } else {
                json!("other/2")
            };
            let other: EvidenceProfile = serde_json::from_value(value).unwrap();
            assert_ne!(trusted.digest().unwrap(), other.digest().unwrap());
            assert!(EvidenceEnvelope::decode(frame.encode(), &other, [1; 32]).is_err());
        }
        for count in [0, 2] {
            let other = EvidenceProfile {
                accelerator_count: count,
                ..profile()
            };
            assert!(other.digest().is_err());
        }
    }

    #[test]
    fn rejects_reordered_objects_even_if_their_hashes_are_consistent() {
        let original = sample();
        let swapped = EvidenceEnvelope::new(
            &profile(),
            [1; 32],
            original.boot_log(),
            original.cpu_report(),
            original.accelerator_report(),
        )
        .unwrap();
        let parse = |wire: &[u8]| {
            EvidenceEnvelope::decode_bound(wire, &profile(), [1; 32], original.digest())
        };
        assert!(parse(original.encode()).is_ok());
        assert!(parse(swapped.encode()).is_err());
    }

    #[test]
    fn rejects_ambiguous_or_missing_policy_selectors() {
        for tag in [
            "",
            "foo bar",
            "CPU",
            "https://provider.invalid",
            "/absolute",
        ] {
            let mut trusted = profile();
            trusted.cpu_provider = tag.into();
            assert!(trusted.digest().is_err());
        }
        for digest in ["AB".repeat(32), "ab".repeat(31), "00".repeat(32)] {
            let trusted = EvidenceProfile {
                reference_digest: digest,
                ..profile()
            };
            assert!(trusted.digest().is_err());
        }
        assert!(EvidenceEnvelope::new(&profile(), [0; 32], b"a", b"b", b"c").is_err());
    }

    #[test]
    fn rejects_noncanonical_fields_and_worker_claims() {
        let envelope = sample();
        let raw = std::str::from_utf8(envelope.encode()).unwrap();
        let reject =
            |bytes: &[u8]| assert!(EvidenceEnvelope::decode(bytes, &profile(), [1; 32]).is_err());
        reject(format!("{raw}\n").as_bytes());
        reject(
            raw.replacen('{', r#"{"domain":"actrium/compute-evidence/1","#, 1)
                .as_bytes(),
        );
        let frame: Value = serde_json::from_str(raw).unwrap();
        for (path, replacement) in [
            ("/domain", json!("actrium/compute-evidence/2")),
            ("/cpu_report/length", json!(2)),
            ("/cpu_report/sha256", json!("ff".repeat(32))),
            ("/boot_log/data", json!("AAAA")),
            ("/accelerator_report/data", json!("W10")),
            ("/accelerator_report/data", json!("W11=")),
            ("/profile/accelerator_count", json!(0)),
        ] {
            let mut changed = frame.clone();
            *changed.pointer_mut(path).unwrap() = replacement;
            reject(jcs(&changed).as_bytes());
        }
        let mut fake = frame.clone();
        fake["attachment"] = json!("verified");
        reject(jcs(&fake).as_bytes());
        let mut missing = frame;
        missing
            .as_object_mut()
            .unwrap()
            .remove("accelerator_report");
        reject(jcs(&missing).as_bytes());
    }

    #[test]
    fn enforces_shared_wire_budget_and_individual_bounds() {
        let raw = vec![0; MAX_CPU + 1];
        let make = |cpu, boot, device| {
            EvidenceEnvelope::new(
                &profile(),
                [1; 32],
                &raw[..cpu],
                &raw[..boot],
                &raw[..device],
            )
        };
        for (cpu, boot, device) in [
            (0, 1, 1),
            (1, 0, 1),
            (1, 1, 0),
            (MAX_CPU + 1, 1, 1),
            (1, MAX_BOOT + 1, 1),
            (1, 1, MAX_ACCELERATOR + 1),
            (MAX_CPU, MAX_BOOT, 1),
        ] {
            assert!(make(cpu, boot, device).is_err());
        }
        for (cpu, boot, device) in [(MAX_CPU, 1, 1), (1, MAX_BOOT, 1), (1, 1, MAX_ACCELERATOR)] {
            let envelope = make(cpu, boot, device).unwrap();
            assert!(EvidenceEnvelope::decode(envelope.encode(), &profile(), [1; 32]).is_ok());
        }
        assert!(
            EvidenceEnvelope::decode(&vec![0; MAX_BODY_BYTES + 1], &profile(), [1; 32]).is_err()
        );
    }
}
