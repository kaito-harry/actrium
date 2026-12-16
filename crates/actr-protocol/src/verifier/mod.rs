//! HTTPS Verifier wire contracts and RFC 8785 signing inputs.
use crate::{ActrId, app_profile::jcs};
use ed25519_dalek::{Signature, VerifyingKey};
use fluent_uri::Uri;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::sync::OnceLock;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

pub use crate::generated::privacy_v1::*;
pub mod compute;
mod policy;
pub use policy::*;

pub const VERIFIER_PATH: &str = "/verifier/v1";
pub const STATE_PATH: &str = "/actr-state";
pub const APPLICATION_PATH: &str = "/application-assurance/query";
pub const ASSURANCE_PATH: &str = "/actr-assurance/query";
pub const CONTENT_TYPE: &str = "application/x-protobuf";
pub const MAX_BODY_BYTES: usize = 128 * 1024;
pub const MAX_TARGETS: usize = 64;
pub const MAX_PROOF_TTL_MS: u64 = 60_000;
pub const LAYOUT_VERSION: u32 = 1;

const MAX_ISSUED_AT_SKEW_MS: u64 = 1_000;

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct RealmVerifier {
    pub url: String,
    pub public_key: String,
    pub policy_digest: String,
}

impl RealmVerifier {
    pub fn validate(&self) -> Result<(), String> {
        let invalid = "verifier.url must be a canonical HTTPS base URL";
        let uri = Uri::parse(self.url.as_str()).map_err(|_| invalid.to_owned())?;
        let authority = uri.authority().ok_or(invalid)?;
        let host = authority.host();
        if uri.scheme().as_str() != "https"
            || uri.has_query()
            || uri.has_fragment()
            || authority.has_userinfo()
            || host.is_empty()
            || !host.bytes().all(|byte| {
                byte.is_ascii_lowercase() || byte.is_ascii_digit() || b".:-[]".contains(&byte)
            })
            || authority.port().is_some_and(|port| {
                port.as_str().parse::<u16>().ok().is_none_or(|number| {
                    number == 0 || number == 443 || number.to_string() != port.as_str()
                })
            })
            || (!uri.path().is_empty()
                && !uri
                    .path()
                    .as_str()
                    .trim_start_matches('/')
                    .split('/')
                    .all(|segment| {
                        !segment.is_empty()
                            && !matches!(segment, "." | "..")
                            && segment
                                .bytes()
                                .all(|b| b.is_ascii_alphanumeric() || b"-._~".contains(&b))
                    }))
            || uri.path().as_str().starts_with("//")
        {
            return Err(invalid.into());
        }
        self.policy_bytes()?;
        self.key()?;
        Ok(())
    }

    pub fn policy_bytes(&self) -> Result<[u8; 32], String> {
        decode_digest(&self.policy_digest).ok_or_else(|| "invalid verifier.policy_digest".into())
    }

    pub fn key(&self) -> Result<VerifyingKey, String> {
        let bytes = decode_digest(&self.public_key).ok_or("invalid verifier.public_key")?;
        let key = VerifyingKey::from_bytes(&bytes).map_err(|_| "invalid verifier.public_key")?;
        if key.is_weak() {
            return Err("invalid verifier.public_key".into());
        }
        Ok(key)
    }

    pub fn endpoint(&self, path: &str) -> String {
        format!("{}{path}", self.url)
    }
}

/// The projection of an accepted Realm Profile into a trusted Host's configuration.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct VerifierBinding {
    #[serde(flatten)]
    pub config: RealmVerifier,
    pub profile_sequence: u64,
}

pub fn decode_digest(value: &str) -> Option<[u8; 32]> {
    if value.len() != 64
        || !value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return None;
    }
    let mut digest = [0; 32];
    hex::decode_to_slice(value, &mut digest).ok()?;
    Some(digest)
}

pub fn hash_bytes(value: &[u8]) -> [u8; 32] {
    Sha256::digest(value).into()
}

fn tagged_json(tag: &str, value: Value) -> Vec<u8> {
    jcs(&json!([tag, value])).into_bytes()
}

pub fn hash_json(tag: &str, value: Value) -> [u8; 32] {
    hash_bytes(&tagged_json(tag, value))
}

/// UTC captured once per process and advanced on a monotonic clock.
pub fn now_ms() -> u64 {
    static CLOCK: OnceLock<(Instant, u64)> = OnceLock::new();
    let read_wall = || -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis()
            .try_into()
            .unwrap_or(u64::MAX)
    };
    let (base, epoch) = CLOCK.get_or_init(|| (Instant::now(), read_wall()));
    static HIGH_WATER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    use std::sync::atomic::Ordering::Relaxed;
    let now = read_wall()
        .max(epoch.saturating_add(base.elapsed().as_millis().try_into().unwrap_or(u64::MAX)));
    now.max(HIGH_WATER.fetch_max(now, Relaxed))
}

pub fn canonical_actr_id(id: &str) -> Result<ActrId, String> {
    let parsed = ActrId::from_string_repr(id).map_err(|error| error.to_string())?;
    if id != parsed.to_string_repr() {
        return Err("noncanonical Actr ID".into());
    }
    Ok(parsed)
}

pub fn principal_id(realm: &str, member: &str) -> String {
    hex::encode(hash_json(
        "actrium/actr-precheck-principal/1",
        json!([realm, member]),
    ))
}

pub fn proof_input(url: &str, credential: &[u8], payload: &[u8], expiry: u64) -> Vec<u8> {
    jcs(&json!([
        "actrium/verifier-https/1",
        "POST",
        url,
        hex::encode(hash_bytes(credential)),
        hex::encode(hash_bytes(payload)),
        expiry.to_string()
    ]))
    .into_bytes()
}

pub fn check_proof(key: &VerifyingKey, proof: &[u8], signature: &[u8]) -> Result<(), String> {
    let signature = Signature::from_slice(signature).map_err(|_| "invalid signature encoding")?;
    key.verify_strict(proof, &signature)
        .map_err(|_| "invalid signature".into())
}

fn nonempty(value: &str) -> bool {
    !value.is_empty() && value.len() <= 512 && !value.chars().any(char::is_control)
}

fn check_state(state: &ActrStateRef) -> Result<(), String> {
    canonical_actr_id(&state.actr_id)?;
    if state.revision == 0 || decode_digest(&state.principal_id).is_none() {
        return Err("invalid state revision or principal".into());
    }
    Ok(())
}

pub fn facts_fingerprints(
    workload: &WorkloadFacts,
    capabilities: &CapabilityFacts,
    host: &HostFacts,
) -> Result<[[u8; 32]; 4], String> {
    if !nonempty(&workload.profile)
        || workload.version.as_ref().is_some_and(|v| !nonempty(v))
        || workload.host_api.as_ref().is_some_and(|v| !nonempty(v))
        || workload.artifact_digest.len() != 32
        || !nonempty(&host.isolation_profile)
        || capabilities
            .catalog_digest
            .as_ref()
            .is_some_and(|v| v.len() != 32)
        || host
            .host_build_digest
            .as_ref()
            .is_some_and(|v| v.len() != 32)
    {
        return Err("invalid workload or Host facts".into());
    }
    let mut ids = BTreeSet::new();
    let mut requested = Vec::new();
    for capability in &capabilities.requested_capabilities {
        if !nonempty(&capability.capability_id) || !ids.insert(&capability.capability_id) {
            return Err("invalid or duplicate capability".into());
        }
        requested.push(json!({
            "capability_id": capability.capability_id, "optional_request": capability.optional_request
        }));
    }
    let mut seen = BTreeSet::new();
    let mut components = Vec::new();
    for component in &capabilities.components {
        if !nonempty(component) || !seen.insert(component) {
            return Err("invalid or duplicate component".into());
        }
        components.push(json!(component));
    }
    requested.sort_by_cached_key(jcs);
    components.sort_by_cached_key(jcs);
    Ok([
        hash_json(
            "actrium/state/package/1",
            json!({
                "profile": workload.profile, "version": workload.version,
                "artifact_digest": hex::encode(&workload.artifact_digest), "host_api": workload.host_api
            }),
        ),
        hash_json("actrium/state/instance/1", json!({})),
        hash_json(
            "actrium/state/capabilities/1",
            json!({
                "catalog_digest": capabilities.catalog_digest.as_ref().map(hex::encode),
                "requested_capabilities": requested, "components": components
            }),
        ),
        hash_json(
            "actrium/state/host/1",
            json!({
                "host_build_digest": host.host_build_digest.as_ref().map(hex::encode),
                "isolation_profile": host.isolation_profile, "debug_enabled": host.debug_enabled
            }),
        ),
    ])
}

pub fn state_digest(
    layout_version: u32,
    state: &ActrStateRef,
    workload: &WorkloadFacts,
    capabilities: &CapabilityFacts,
    host: &HostFacts,
) -> Result<[u8; 32], String> {
    if layout_version != LAYOUT_VERSION {
        return Err("unsupported Actr state layout".into());
    }
    check_state(state)?;
    let [package, instance, capabilities, host] = facts_fingerprints(workload, capabilities, host)?;
    Ok(hash_json(
        "actrium/actr-state/1",
        json!([
            layout_version,
            state.actr_id,
            state.principal_id,
            state.revision.to_string(),
            hex::encode(package),
            hex::encode(instance),
            hex::encode(capabilities),
            hex::encode(host)
        ]),
    ))
}

pub fn evidence_digest(evidence: &SubmitActrStateEvidenceRequest) -> Result<[u8; 32], String> {
    state_digest(
        evidence.layout_version,
        evidence.state.as_ref().ok_or("missing Actr state")?,
        evidence.workload.as_ref().ok_or("missing workload")?,
        evidence
            .capabilities
            .as_ref()
            .ok_or("missing capabilities")?,
        evidence.host.as_ref().ok_or("missing Host facts")?,
    )
}

/// Strength of a result: lower is stronger. The wire values are not ordered by
/// strength, so never compare them directly.
///
/// `CONTROLLED` (deep green) < `PRECHECK_CONTROLLED` (light green) <
/// `UNKNOWN` < `UNCONTROLLED`.
fn result_weakness(result: AssuranceResult) -> u8 {
    match result {
        AssuranceResult::Controlled => 0,
        AssuranceResult::PrecheckControlled => 1,
        AssuranceResult::Unknown | AssuranceResult::Unspecified => 2,
        AssuranceResult::Uncontrolled => 3,
    }
}

/// The weaker of two results. An unspecified result counts as `UNKNOWN`.
pub fn weaker_result(a: AssuranceResult, b: AssuranceResult) -> AssuranceResult {
    if result_weakness(b) > result_weakness(a) {
        b
    } else {
        a
    }
}

/// [`weaker_result`] over wire values. Rejects values outside the enumeration.
pub fn weaker_result_value(a: i32, b: i32) -> Result<i32, String> {
    Ok(weaker_result(assurance_result(a)?, assurance_result(b)?) as i32)
}

fn assurance_result(value: i32) -> Result<AssuranceResult, String> {
    AssuranceResult::try_from(value)
        .ok()
        .filter(|result| *result != AssuranceResult::Unspecified)
        .ok_or_else(|| "invalid assurance result".into())
}

fn state_json(state: &ActrStateRef) -> Result<Value, String> {
    check_state(state)?;
    if state.actr_state_digest.len() != 32 {
        return Err("invalid state digest".into());
    }
    Ok(json!({
        "actr_id": state.actr_id, "principal_id": state.principal_id,
        "revision": state.revision.to_string(), "actr_state_digest": hex::encode(&state.actr_state_digest)
    }))
}

pub fn actr_assurance_input(claims: &AssuranceClaims) -> Result<Vec<u8>, String> {
    assurance_result(claims.result)?;
    let subject = state_json(claims.subject.as_ref().ok_or("missing assurance subject")?)?;
    if claims.layout_version != LAYOUT_VERSION
        || claims.policy_digest.len() != 32
        || claims.issued_at_ms >= claims.not_after_ms
    {
        return Err("invalid assurance layout, policy or lifetime".into());
    }
    let mut keys = BTreeSet::new();
    let mut findings = Vec::new();
    for finding in &claims.findings {
        assurance_result(finding.result)?;
        if !nonempty(&finding.code)
            || finding.capability_id.as_ref().is_some_and(|v| !nonempty(v))
            || !keys.insert((&finding.code, &finding.capability_id))
        {
            return Err("invalid or duplicate finding".into());
        }
        findings.push(json!({
            "code": finding.code, "result": finding.result, "capability_id": finding.capability_id
        }));
    }
    findings.sort_by_cached_key(jcs);
    Ok(tagged_json(
        "actrium/actr-assurance/precheck/1",
        json!({
            "layout_version": claims.layout_version, "subject": subject,
            "policy_digest": hex::encode(&claims.policy_digest), "result": claims.result, "findings": findings,
            "issued_at_ms": claims.issued_at_ms.to_string(), "not_after_ms": claims.not_after_ms.to_string()
        }),
    ))
}

pub fn application_assurance_input(claims: &ApplicationAssuranceClaims) -> Result<Vec<u8>, String> {
    assurance_result(claims.result)?;
    if claims.profile_sequence == 0
        || claims.policy_digest.len() != 32
        || claims.issued_at_ms >= claims.not_after_ms
        || claims.members.len() != 2
        || claims.front_actr_id == claims.service_actr_id
    {
        return Err("invalid application assurance".into());
    }
    let mut members = claims.members.iter().collect::<Vec<_>>();
    members.sort_by(|a, b| a.actr_id.cmp(&b.actr_id));
    let mut seen = BTreeSet::new();
    let members = members.into_iter().map(|member| {
        if canonical_actr_id(&member.actr_id)?.realm != claims.realm
            || member.actr_state_digest.len() != 32
            || member.actr_assurance_signature.len() != 64
            || !seen.insert(&member.actr_id)
            || (member.actr_id != claims.front_actr_id && member.actr_id != claims.service_actr_id)
        {
            return Err("invalid application member".into());
        }
        Ok(json!({
            "actr_id": member.actr_id, "actr_state_digest": hex::encode(&member.actr_state_digest),
            "actr_assurance_signature": hex::encode(&member.actr_assurance_signature)
        }))
    }).collect::<Result<Vec<_>, String>>()?;
    Ok(tagged_json(
        "actrium/application-assurance/precheck/1",
        json!({
            "realm": claims.realm, "profile_sequence": claims.profile_sequence.to_string(),
            "front_actr_id": claims.front_actr_id, "service_actr_id": claims.service_actr_id,
            "policy_digest": hex::encode(&claims.policy_digest), "members": members, "result": claims.result,
            "issued_at_ms": claims.issued_at_ms.to_string(), "not_after_ms": claims.not_after_ms.to_string()
        }),
    ))
}

fn assurance_is_live(issued_at: u64, not_after: u64, now: u64) -> bool {
    // The issuer and verifier can disagree slightly about a fresh issue time.
    // The signed expiry remains the cutoff.
    issued_at <= now.saturating_add(MAX_ISSUED_AT_SKEW_MS) && now < not_after
}

pub fn verify_actr_assurance<'a>(
    config: &RealmVerifier,
    assurance: &'a ActrAssurance,
    expected_id: &str,
    now: u64,
) -> Result<&'a AssuranceClaims, String> {
    let claims = assurance
        .claims
        .as_ref()
        .ok_or("missing assurance claims")?;
    if claims.policy_digest.as_ref() != config.policy_bytes()?
        || claims
            .subject
            .as_ref()
            .is_none_or(|state| state.actr_id != expected_id)
        || !assurance_is_live(claims.issued_at_ms, claims.not_after_ms, now)
    {
        return Err("assurance does not match the current Actr, policy or time".into());
    }
    check_proof(
        &config.key()?,
        &actr_assurance_input(claims)?,
        &assurance.signature,
    )?;
    Ok(claims)
}

pub fn verify_application_assurance<'a>(
    binding: &VerifierBinding,
    assurance: &'a ApplicationAssurance,
    front_id: &str,
    service_id: &str,
    front: &ActrAssurance,
    service: &ActrAssurance,
    now: u64,
) -> Result<&'a ApplicationAssuranceClaims, String> {
    let claims = assurance
        .claims
        .as_ref()
        .ok_or("missing application claims")?;
    if claims.profile_sequence != binding.profile_sequence
        || claims.front_actr_id != front_id
        || claims.service_actr_id != service_id
        || claims.policy_digest.as_ref() != binding.config.policy_bytes()?
        || !assurance_is_live(claims.issued_at_ms, claims.not_after_ms, now)
    {
        return Err("application assurance does not match the current binding".into());
    }
    check_proof(
        &binding.config.key()?,
        &application_assurance_input(claims)?,
        &assurance.signature,
    )?;
    let front_claims = verify_actr_assurance(&binding.config, front, front_id, now)?;
    let service_claims = verify_actr_assurance(&binding.config, service, service_id, now)?;
    if claims.result != weaker_result_value(front_claims.result, service_claims.result)?
        || claims.not_after_ms != front_claims.not_after_ms.min(service_claims.not_after_ms)
        || claims.issued_at_ms < front_claims.issued_at_ms.max(service_claims.issued_at_ms)
    {
        return Err("invalid application result or lifetime".into());
    }
    for (node, node_claims) in [(front, front_claims), (service, service_claims)] {
        let state = node_claims.subject.as_ref().ok_or("missing member state")?;
        if !claims.members.iter().any(|member| {
            member.actr_id == state.actr_id
                && member.actr_state_digest == state.actr_state_digest
                && member.actr_assurance_signature == node.signature
        }) {
            return Err("application assurance covers another member conclusion".into());
        }
    }
    Ok(claims)
}
