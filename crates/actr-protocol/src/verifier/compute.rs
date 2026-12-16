//! Canonical single-GPU challenge binding. No vendor dependency or raw
//! evidence is required by the caller that checks a session result.
use super::{canonical_actr_id, decode_digest, hash_bytes};
use crate::app_profile::jcs;
use serde_json::json;
use sha2::{Digest, Sha512};

pub mod context;
pub mod evidence;
pub mod execution;
pub mod proofs;
pub mod receipt;
pub mod transport;

pub const CONTEXT_DOMAIN: &str = "actrium/compute-context/1";
/// Versioned Guest projection. Admission never issues a model key.
pub const TICKET_DOMAIN: &str = "actrium/compute-ticket/1";
pub const POLICY_VERSION: &str = "default-v1";

#[derive(Clone, Debug)]
pub struct Binding {
    pub context: [u8; 32],
    pub gpu_nonce: [u8; 32],
}
impl Binding {
    pub fn parse(fields: &[String; 24]) -> Result<Self, &'static str> {
        if fields[0] != CONTEXT_DOMAIN
            || fields
                .iter()
                .any(|s| s.is_empty() || s.len() > 512 || s.chars().any(char::is_control))
        {
            return Err("invalid compute context");
        }
        if fields[1].len() != 32
            || !fields[1]
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err("invalid challenge ID");
        }
        for index in [2, 5, 7, 8, 14, 15, 16, 17, 20, 21, 22] {
            if decode_digest(&fields[index]).is_none_or(|bytes| bytes == [0; 32]) {
                return Err("invalid or missing digest");
            }
        }
        for index in [9, 10] {
            let id = uuid::Uuid::parse_str(&fields[index]).map_err(|_| "invalid launch ID")?;
            if id.is_nil() || id.to_string() != fields[index] {
                return Err("noncanonical launch ID");
            }
        }
        for index in [6, 11, 12, 13, 23] {
            let number = fields[index]
                .parse::<u64>()
                .map_err(|_| "invalid integer")?;
            if number == 0 || number.to_string() != fields[index] {
                return Err("noncanonical integer");
            }
        }
        if canonical_actr_id(&fields[4])
            .map_err(|_| "invalid ActrId")?
            .realm
            != fields[3]
        {
            return Err("wrong Realm");
        }
        if !matches!(fields[19].as_str(), "runtime-admission" | "serve-session") {
            return Err("invalid purpose");
        }
        Ok(Self::from_context_digest(hash_bytes(
            jcs(&json!(fields)).as_bytes(),
        )))
    }

    /// Derive the hardware challenge for a previously authenticated v1 transcript.
    /// Callers handling wire input must validate the complete context first.
    pub fn from_context_digest(context: [u8; 32]) -> Self {
        let gpu_nonce =
            hash_bytes(jcs(&json!(["actrium/gpu-nonce/1", hex::encode(context)])).as_bytes());
        Self { context, gpu_nonce }
    }

    pub fn report_data(&self, gpu_bytes: &[u8]) -> [u8; 64] {
        let input = json!([
            "actrium/cpu-report/1",
            hex::encode(self.context),
            hex::encode(hash_bytes(gpu_bytes))
        ]);
        Sha512::digest(jcs(&input).as_bytes()).into()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    // Keep the wire layout independent of Context::fields. Expected hashes
    // were calculated separately over compact JSON arrays of ASCII strings.
    pub(super) const CONTEXT: &str =
        "fc995879c64327b306f456bb2407b1cd7a0c15da404d6bd8609637dba2184443";
    pub(super) const NONCE: &str =
        "af5999e05a0c2cba1adc619711dae76fb00e12de154d8079c37fafac5e45457d";
    pub(super) const REPORTS: [(&[u8], &str, &str); 2] = [
        (
            br#"{"synthetic":"gpu-v1"}"#,
            "f4b101fe4a353a846d906ffb93620e509016fbf95b7f639bf717ab8450780e5a",
            concat!(
                "f4220cfa039eec07876e07df508592136096355005c4ca5261415c22ce524453",
                "ef42bf88671f079ae8fc49f8c2d021027360505bb016b205876c770b9b399a99"
            ),
        ),
        (
            b"{\"synthetic\":\"gpu-v1\"}\n",
            "80b05022b79e64286f20cfcd3070e82645464dbb9f3f1b8b5006114632c0ef76",
            concat!(
                "41b2d59dc66945ca0bcf9d2cb2732a8bb4452f5a3ca54d4fa6d7c55ec8832364",
                "59d95c13669aa6ce72d4405677b46043d453e1ec3df0c202f9015acea69dcfa9"
            ),
        ),
    ];

    pub(super) fn wire_fields() -> [String; 24] {
        [
            "actrium/compute-context/1".into(),
            "01".repeat(16),
            "02".repeat(32),
            "fixture@example.test".into(),
            "1.fixture@example.test".into(),
            "ab".repeat(32),
            "12".into(),
            "07".repeat(32),
            "08".repeat(32),
            "00000000-0000-0000-0000-000000000001".into(),
            "00000000-0000-0000-0000-000000000002".into(),
            "27".into(),
            "9".into(),
            "7".into(),
            "0e".repeat(32),
            "0f".repeat(32),
            "10".repeat(32),
            "11".repeat(32),
            "client.example.test".into(),
            "serve-session".into(),
            "07d95244ad41f8613c5a4e3c85baa31ba2ce46ec8838a7e68eebc5ac8714fcf9".into(),
            "16".repeat(32),
            "17".repeat(32),
            "1800000000000".into(),
        ]
    }

    #[test]
    fn binding_interop_and_mutations() {
        let fields = wire_fields();
        let expected = Binding::parse(&fields).unwrap();
        let scope = json!([fields[19], "14".repeat(32), "15".repeat(32)]);
        assert_eq!(hex::encode(hash_bytes(jcs(&scope).as_bytes())), fields[20]);
        let mut unsupported = fields.clone();
        unsupported[19] = "model-load".into();
        assert!(Binding::parse(&unsupported).is_err());
        assert_eq!(hex::encode(expected.context), CONTEXT);
        assert_eq!(hex::encode(expected.gpu_nonce), NONCE);
        for (gpu, digest, report_data) in REPORTS {
            assert_eq!(hex::encode(hash_bytes(gpu)), digest);
            assert_eq!(hex::encode(expected.report_data(gpu)), report_data);
        }
        for i in 0..24 {
            let mut bad = fields.clone();
            bad[i].push('x');
            if let Ok(actual) = Binding::parse(&bad) {
                assert_ne!(actual.gpu_nonce, expected.gpu_nonce);
                assert_ne!(actual.report_data(b"x"), expected.report_data(b"x"));
            }
        }
    }
}
