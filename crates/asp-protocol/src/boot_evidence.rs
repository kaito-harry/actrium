//! Public, boot-scoped inputs to the independent Fresh ASP review.
//! An upload is an observation. It never authenticates the platform or grants a launch.
use crate::authorization::FreshBootBinding;
use actr_protocol::{
    ActrType,
    app_profile::jcs,
    verifier::{compute::Binding, hash_bytes},
};
use anyhow::{Result, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::net::Ipv4Addr;

pub const MAX_BOOT_EVIDENCE_BYTES: usize = 320 * 1024;

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct BootQuery {
    pub boot: FreshBootBinding,
    pub nonce: [u8; 32],
}

/// The operator supplies a new random challenge for each boot. No credentials,
/// delivery locations, file contents or environment settings belong here.
#[derive(Clone, Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct BootMaterials {
    pub workload: Value,
    pub relay_host: String,
    pub relay_address: Ipv4Addr,
    pub challenge: [u8; 32],
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct MaterialsResponse {
    pub query: BootQuery,
    pub materials: Option<BootMaterials>,
}

/// Public attestation artifacts only. Preserve the original base64 strings
/// because the TDX report binds the exact bytes of the NVIDIA evidence.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct BootEvidence {
    pub boot: FreshBootBinding,
    pub challenge: [u8; 32],
    pub launcher: [u8; 32],
    pub inventory: Value,
    pub tdx_quote: String,
    pub ccel: String,
    pub gpu: String,
}

#[derive(Serialize)]
pub struct EvidenceRequest {
    pub nonce: [u8; 32],
    #[serde(flatten)]
    pub evidence: BootEvidence,
}

// A flattened Serde field can otherwise silently discard unknown members.
// Check duplicates before splitting the transport nonce from the report.
impl<'de> Deserialize<'de> for EvidenceRequest {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        use serde::de::Error;
        let mut document = actr_protocol::signed_json::deserialize(deserializer)?;
        let nonce = document
            .as_object_mut()
            .and_then(|obj| obj.remove("nonce"))
            .ok_or_else(|| D::Error::missing_field("nonce"))?;
        Ok(Self {
            nonce: serde_json::from_value(nonce).map_err(D::Error::custom)?,
            evidence: serde_json::from_value(document).map_err(D::Error::custom)?,
        })
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct EvidenceResponse {
    pub query: BootQuery,
    pub accepted: bool,
}

impl BootMaterials {
    pub fn check(&self) -> Result<()> {
        let ip = self.relay_address;
        ensure!(
            self.challenge != [0; 32]
                && !ip.is_unspecified()
                && !ip.is_loopback()
                && !ip.is_multicast()
                && !ip.is_broadcast()
                && !ip.is_link_local(),
            "invalid relay address or challenge"
        );
        let obj = self
            .workload
            .as_object()
            .ok_or_else(|| anyhow::anyhow!("expected workload"))?;
        let service = obj
            .get("service")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let actor = ActrType::from_program_identity(service)
            .map_err(|_| anyhow::anyhow!("invalid workload identity"))?;
        ensure!(
            actor.publisher == self.relay_host
                && actor.to_program_identity() == service
                && jcs(&self.workload).len() <= 65536
                && obj.len() == 9,
            "workload does not match relay"
        );
        // Allow only path components, never URLs. The launcher independently
        // validates the executable, resources, policy and contract routes.
        for key in [
            "entry",
            "runtime_dir",
            "oci",
            "contract",
            "index",
            "model_prefix",
            "runtime",
        ] {
            let path = obj.get(key).and_then(Value::as_str).unwrap_or_default();
            ensure!(
                (1..=512).contains(&path.len())
                    && path
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"._-/".contains(&b))
                    && path.split('/').all(|s| !matches!(s, "." | "..")),
                "invalid workload path"
            );
        }
        ensure!(
            obj.get("routes")
                .and_then(Value::as_array)
                .is_some_and(|r| {
                    !r.is_empty()
                        && r.len() <= 128
                        && r.iter().all(|route| {
                            route.as_str().is_some_and(|s| {
                                (1..=512).contains(&s.len())
                                    && s.bytes()
                                        .all(|b| b.is_ascii_alphanumeric() || b"._".contains(&b))
                            })
                        })
                }),
            "invalid workload routes"
        );
        Ok(())
    }
}

fn digest(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|v| v.is_ascii_digit() || (b'a'..=b'f').contains(&v))
        && s.bytes().any(|v| v != b'0')
}

fn check_inventory(raw: &Value, workload: &Value) -> Result<()> {
    let obj = raw
        .as_object()
        .ok_or_else(|| anyhow::anyhow!("missing inventory"))?;
    ensure!(obj.len() == 12, "unexpected inventory fields");
    for key in [
        "policy",
        "workload",
        "smi",
        "nvat",
        "nvat_library",
        "device",
        "driver",
        "umoci",
    ] {
        ensure!(
            obj.get(key).and_then(Value::as_str).is_some_and(digest),
            "invalid inventory digest"
        );
    }
    ensure!(
        obj["workload"] == hex::encode(hash_bytes(jcs(workload).as_bytes())),
        "wrong workload digest"
    );
    for key in ["kernel", "driver_version"] {
        ensure!(
            obj.get(key)
                .and_then(Value::as_str)
                .is_some_and(|s| (1..=255).contains(&s.len())
                    && s.bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"._+-".contains(&b))),
            "invalid inventory version"
        );
    }
    for key in ["tools", "drivers"] {
        let map = obj
            .get(key)
            .and_then(Value::as_object)
            .ok_or_else(|| anyhow::anyhow!("missing inventory digests"))?;
        ensure!(
            (1..=64).contains(&map.len())
                && map.iter().all(|(k, v)| (1..=160).contains(&k.len())
                    && k.bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"._-/".contains(&b))
                    && v.as_str().is_some_and(digest)),
            "invalid inventory entries"
        );
    }
    Ok(())
}

fn decode(s: &str, max: usize) -> Result<Vec<u8>> {
    ensure!(
        !s.is_empty() && s.len() <= max.div_ceil(3) * 4,
        "invalid evidence size"
    );
    let bytes = STANDARD.decode(s)?;
    ensure!(bytes.len() <= max, "oversized evidence");
    Ok(bytes)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GpuReport<'a> {
    arch: &'a str,
    nonce: &'a str,
    certificate: &'a str,
    evidence: &'a str,
}

impl BootEvidence {
    pub fn binding(&self, inputs: &BootMaterials) -> Binding {
        let context = hash_bytes(
            jcs(&json!([
                "nahwa/fresh-boot-evidence/1",
                self.boot,
                self.challenge,
                self.launcher,
                self.inventory,
                inputs.relay_host,
                inputs.relay_address
            ]))
            .as_bytes(),
        );
        Binding::from_context_digest(context)
    }

    /// Check framing and scope, not signatures. The independent appraiser
    /// must verify the quote, GPU report, boot log, and inventory before use.
    pub fn check(&self, inputs: &BootMaterials) -> Result<()> {
        inputs.check()?;
        self.boot.check().map_err(anyhow::Error::msg)?;
        ensure!(
            inputs.challenge == self.challenge
                && !ed25519_dalek::VerifyingKey::from_bytes(&self.launcher)?.is_weak(),
            "invalid challenge or launcher"
        );
        check_inventory(&self.inventory, &inputs.workload)?;
        let binding = self.binding(inputs);
        let raw = decode(&self.gpu, 32 * 1024)?;
        let [gpu]: [GpuReport<'_>; 1] = serde_json::from_slice(&raw)?;
        ensure!(
            gpu.arch == "HOPPER" && gpu.nonce == hex::encode(binding.gpu_nonce),
            "invalid GPU challenge"
        );
        decode(gpu.certificate, 32 * 1024)?;
        decode(gpu.evidence, 32 * 1024)?;
        decode(&self.ccel, 64 * 1024)?;
        let quote = decode(&self.tdx_quote, 64 * 1024)?;
        ensure!(
            quote.len() >= 1024 && quote[4..8] == 0x81u32.to_le_bytes(),
            "invalid TDX quote header"
        );
        // The 48-byte quote header is followed by a type and size in v5.
        // TDX 1.0 and 1.5 share the report data field in the first 584 bytes.
        let body = match u16::from_le_bytes([quote[0], quote[1]]) {
            4 => 48,
            5 => {
                let kind = u16::from_le_bytes(quote[48..50].try_into()?);
                let size = u32::from_le_bytes(quote[50..54].try_into()?);
                ensure!(
                    matches!((kind, size), (2, 584) | (3, 648)),
                    "unsupported TDX body"
                );
                54
            }
            _ => anyhow::bail!("unsupported TDX quote format"),
        };
        ensure!(
            quote[body + 520..body + 584] == binding.report_data(&raw),
            "wrong TDX report data"
        );
        Ok(())
    }
}
