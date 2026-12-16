//! Trusted Host support for the Realm's HTTPS Verifier.
use crate::{ActrRef, actr_ref::ActrRefShared, issuer_client::ActrKeySigner};
use actr_protocol::{IdentityClaims, prost::Message, verifier::*};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::Write,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};
use tokio_util::sync::CancellationToken;

mod facts;
mod possession;
mod view;
pub use facts::{
    CATALOG_FILE, keel_host_manifest, keel_windows_host_manifest, wasm_catalog, wasm_host_manifest,
};
pub(crate) use facts::{Snapshot, keel_components};
pub use possession::ComputeProof;
pub use view::{ActrAssuranceDetail, AssuranceReview};

const UNAVAILABLE: &str = "VERIFIER_UNAVAILABLE";
const INVALID: &str = "ASSURANCE_INVALID";
const CHANGED: &str = "STATE_CHANGED";
const NOT_CONFIGURED: &str = "VERIFIER_NOT_CONFIGURED";
const TRUST_INVALID: &str = "VERIFIER_TRUST_INVALID";
const PRESENTATION_TTL_MS: u64 = 20_000;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(8);

#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub struct VerifierError(&'static str);

impl VerifierError {
    pub fn code(&self) -> &'static str {
        self.0
    }
}

pub(crate) struct Client {
    binding: VerifierBinding,
    http: reqwest::Client,
    latest_proof_expiry: AtomicU64,
    high_water: Mutex<BTreeMap<String, (u64, u64, bytes::Bytes)>>,
}

fn request_error(error: reqwest::Error) -> VerifierError {
    let mut cause: Option<&(dyn std::error::Error + 'static)> = Some(&error);
    while let Some(current) = cause {
        if matches!(
            current.downcast_ref::<rustls::Error>(),
            Some(rustls::Error::InvalidCertificate(_) | rustls::Error::NoCertificatesPresented)
        ) {
            return VerifierError(TRUST_INVALID);
        }
        cause = current.source();
    }
    VerifierError(UNAVAILABLE)
}

struct Identity {
    id: String,
    credential: Vec<u8>,
    claims: IdentityClaims,
    generation: u64,
}

async fn identity(shared: &ActrRefShared) -> Result<Identity, VerifierError> {
    let session = shared
        .session_state
        .as_ref()
        .ok_or(VerifierError(UNAVAILABLE))?;
    let snapshot = session.snapshot().await;
    let claims = IdentityClaims::decode(snapshot.credential.claims.clone())
        .map_err(|_| VerifierError(UNAVAILABLE))?;
    let id = snapshot.actr_id.to_string_repr();
    if id != claims.actr_id
        || claims.actr_public_key.as_deref() != Some(&shared.actr_signer.public_key())
    {
        return Err(VerifierError(TRUST_INVALID));
    }
    Ok(Identity {
        id,
        generation: snapshot.generation,
        credential: snapshot.credential.encode_to_vec(),
        claims,
    })
}

fn next_proof_expiry(
    latest_proof_expiry: &AtomicU64,
    now: u64,
    credential_expiry: u64,
) -> Result<u64, VerifierError> {
    let last = credential_expiry.min(now.saturating_add(MAX_PROOF_TTL_MS));
    let mut previous = latest_proof_expiry.load(Ordering::Relaxed);
    loop {
        let Some(next) = previous.checked_add(1) else {
            return Err(VerifierError("UNAUTHENTICATED"));
        };
        let expiry = now.saturating_add(30_000).min(last).max(next);
        if !(now < expiry && expiry <= last) {
            return Err(VerifierError("UNAUTHENTICATED"));
        }
        match latest_proof_expiry.compare_exchange_weak(
            previous,
            expiry,
            Ordering::Relaxed,
            Ordering::Relaxed,
        ) {
            Ok(_) => return Ok(expiry),
            Err(actual) => previous = actual,
        }
    }
}

impl Client {
    fn new(binding: VerifierBinding) -> Result<Self, VerifierError> {
        binding
            .config
            .validate()
            .map_err(|_| VerifierError(TRUST_INVALID))?;
        if binding.profile_sequence == 0 {
            return Err(VerifierError(TRUST_INVALID));
        }
        crate::timer::register_external(
            crate::timer::ids::EXTERNAL_VERIFIER_HTTP_REQUEST,
            REQUEST_TIMEOUT,
        );
        let http = reqwest::Client::builder()
            .https_only(true)
            .redirect(reqwest::redirect::Policy::none())
            .timeout(REQUEST_TIMEOUT)
            .build()
            .map_err(|_| VerifierError(UNAVAILABLE))?;
        Ok(Self {
            binding,
            http,
            latest_proof_expiry: AtomicU64::new(0),
            high_water: Mutex::default(),
        })
    }

    fn policy(&self) -> Result<bytes::Bytes, VerifierError> {
        Ok(self
            .binding
            .config
            .policy_bytes()
            .map_err(|_| VerifierError(TRUST_INVALID))?
            .to_vec()
            .into())
    }

    fn proof_expiry(&self, now: u64, credential_expiry: u64) -> Result<u64, VerifierError> {
        next_proof_expiry(&self.latest_proof_expiry, now, credential_expiry)
    }

    async fn send<M: Message + Default>(
        &self,
        shared: &ActrRefShared,
        identity_before: &Identity,
        path: &'static str,
        payload: impl Message,
    ) -> Result<M, VerifierError> {
        let url = self.binding.config.endpoint(path);
        let endpoint = reqwest::Url::parse(&url).map_err(|_| VerifierError(TRUST_INVALID))?;
        if endpoint.as_str() != url {
            return Err(VerifierError(TRUST_INVALID));
        }
        let payload = payload.encode_to_vec();
        let expiry = self.proof_expiry(
            now_ms(),
            identity_before.claims.expires_at.saturating_mul(1000),
        )?;
        let signature = shared
            .actr_signer
            .sign_payload(&proof_input(
                &url,
                &identity_before.credential,
                &payload,
                expiry,
            ))
            .map_err(|_| VerifierError(UNAVAILABLE))?;
        let body = VerifierHttpsRequest {
            actr_credential: identity_before.credential.clone().into(),
            payload: payload.into(),
            expires_at_ms: expiry,
            signature: signature.to_vec().into(),
        };
        let mut response = self
            .http
            .post(endpoint)
            .header(reqwest::header::CONTENT_TYPE, CONTENT_TYPE)
            .body(body.encode_to_vec())
            .send()
            .await
            .map_err(request_error)?;
        let status = response.status();
        let content = response
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok());
        if status.is_redirection() {
            return Err(VerifierError(TRUST_INVALID));
        }
        if status == 200 && content != Some(CONTENT_TYPE) {
            return Err(VerifierError(INVALID));
        }
        let mut raw = Vec::new();
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|_| VerifierError(UNAVAILABLE))?
        {
            if raw.len() + chunk.len() > MAX_BODY_BYTES {
                return Err(VerifierError(INVALID));
            }
            raw.extend_from_slice(&chunk);
        }
        if status != 200 {
            let code = serde_json::from_slice::<serde_json::Value>(&raw).ok();
            return Err(VerifierError(view::wire_code(
                code.as_ref().and_then(|v| v["code"].as_str()),
            )));
        }
        let after = identity(shared).await?;
        if identity_before.id != after.id || identity_before.generation != after.generation {
            return Err(VerifierError(CHANGED));
        }
        M::decode(raw.as_slice()).map_err(|_| VerifierError(INVALID))
    }

    async fn report(
        &self,
        shared: &ActrRefShared,
        facts: &Snapshot,
        directory: &Path,
    ) -> Result<u64, VerifierError> {
        let identity = identity(shared).await?;
        let facts_copy = facts.clone();
        let dir = directory.to_owned();
        let id = identity.id.clone();
        let principal = principal_id(&identity.claims.realm, &identity.claims.member);
        let state =
            tokio::task::spawn_blocking(move || persisted_state(&dir, id, principal, &facts_copy))
                .await
                .map_err(|_| VerifierError(UNAVAILABLE))?
                .map_err(|error| {
                    tracing::warn!(%error, "Cannot restore the Actr evidence revision");
                    VerifierError(CHANGED)
                })?;
        let response: SubmitActrStateEvidenceResponse = self
            .send(
                shared,
                &identity,
                STATE_PATH,
                SubmitActrStateEvidenceRequest {
                    state: Some(state.clone()),
                    policy_digest: self.policy()?,
                    layout_version: LAYOUT_VERSION,
                    workload: Some(facts.workload.clone()),
                    capabilities: Some(facts.capabilities.clone()),
                    host: Some(facts.host.clone()),
                },
            )
            .await?;
        let assurance = response.assurance.ok_or(VerifierError(INVALID))?;
        let now = now_ms();
        let claims = verify_actr_assurance(&self.binding.config, &assurance, &identity.id, now)
            .map_err(|_| VerifierError(INVALID))?;
        if claims.subject.as_ref() != Some(&state) {
            return Err(VerifierError(CHANGED));
        }
        let remaining = claims.not_after_ms - now;
        let renew = (claims.not_after_ms - claims.issued_at_ms)
            .div_ceil(3)
            .min(60_000);
        Ok(remaining.saturating_sub(renew).max(100))
    }

    fn check_current(&self, state: &ActrStateRef, issued: u64) -> Result<(), VerifierError> {
        let mut high_water = self
            .high_water
            .lock()
            .map_err(|_| VerifierError(UNAVAILABLE))?;
        if let Some((last_revision, last_issued, last_digest)) = high_water.get(&state.actr_id)
            && (state.revision < *last_revision
                || (state.revision == *last_revision
                    && (issued < *last_issued || state.actr_state_digest != *last_digest)))
        {
            return Err(VerifierError(CHANGED));
        }
        high_water.insert(
            state.actr_id.clone(),
            (state.revision, issued, state.actr_state_digest.clone()),
        );
        Ok(())
    }
}

#[derive(Serialize, Deserialize)]
struct Revision {
    principal: String,
    revision: u64,
    facts: [[u8; 32]; 4],
}

fn persisted_state(
    directory: &Path,
    id: String,
    principal: String,
    facts: &Snapshot,
) -> anyhow::Result<ActrStateRef> {
    let fingerprints = facts_fingerprints(&facts.workload, &facts.capabilities, &facts.host)
        .map_err(anyhow::Error::msg)?;
    fs::create_dir_all(directory)?;
    let stem = hex::encode(hash_bytes(id.as_bytes()));
    let lock = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .open(directory.join(format!("{stem}.lock")))?;
    lock.lock()?;
    let path = directory.join(format!("{stem}.json"));
    let previous: Option<Revision> = match fs::read(&path) {
        Ok(bytes) => Some(serde_json::from_slice(&bytes)?),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(error) => return Err(error.into()),
    };
    let revision = match &previous {
        Some(previous) if previous.principal != principal || previous.revision == 0 => {
            anyhow::bail!("retained revision belongs to a different Actr principal");
        }
        Some(previous) if previous.facts == fingerprints => previous.revision,
        Some(previous) => previous
            .revision
            .checked_add(1)
            .ok_or_else(|| anyhow::anyhow!("Actr revision exhausted"))?,
        None => 1,
    };
    if previous
        .as_ref()
        .is_none_or(|previous| previous.revision != revision)
    {
        let mut staged = tempfile::NamedTempFile::new_in(directory)?;
        staged.write_all(&serde_json::to_vec(&Revision {
            principal: principal.clone(),
            revision,
            facts: fingerprints,
        })?)?;
        staged.as_file().sync_all()?;
        staged.persist(&path)?;
        #[cfg(unix)]
        fs::File::open(directory)?.sync_all()?;
    }
    let mut state = ActrStateRef {
        actr_id: id,
        principal_id: principal,
        revision,
        ..Default::default()
    };
    state.actr_state_digest = state_digest(
        LAYOUT_VERSION,
        &state,
        &facts.workload,
        &facts.capabilities,
        &facts.host,
    )
    .map_err(anyhow::Error::msg)?
    .to_vec()
    .into();
    Ok(state)
}

pub(crate) fn start(
    reference: &ActrRef,
    binding: VerifierBinding,
    facts: Option<Snapshot>,
    storage: PathBuf,
) {
    let client = match Client::new(binding) {
        Ok(client) => Arc::new(client),
        Err(error) => {
            tracing::warn!(%error, "Could not configure the Realm Verifier");
            return;
        }
    };
    if reference.shared.verifier.set(client.clone()).is_err() {
        return;
    }
    let Some(facts) = facts else { return };
    let shared = Arc::downgrade(&reference.shared);
    let stop: CancellationToken = reference.shared.shutdown_token.clone();
    let directory = storage.join("verifier-revisions");
    let session = reference.shared.session_state.clone();
    tokio::spawn(async move {
        let mut readiness = session
            .as_ref()
            .map(|session| session.subscribe_readiness());
        loop {
            let Some(shared) = shared.upgrade() else {
                return;
            };
            let (timer, delay) = tokio::select! {
                _ = stop.cancelled() => return,
                report = client.report(&shared, &facts, &directory) => match report {
                    Ok(renew_after_ms) => (crate::timer::ids::VERIFIER_EVIDENCE_RENEWAL, renew_after_ms),
                    Err(error) => {
                        tracing::debug!(code = error.code(), "Verifier evidence has not been signed");
                        (crate::timer::ids::VERIFIER_EVIDENCE_RETRY, 2_000)
                    }
                }
            };
            drop(shared);
            tokio::select! {
                _ = stop.cancelled() => return,
                _ = crate::timer::sleep(timer, Duration::from_millis(delay)) => {}
                changed = async {
                    match &mut readiness {
                        Some(readiness) => readiness.changed().await,
                        None => std::future::pending().await,
                    }
                } => if changed.is_err() { return },
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn restoring_the_same_actr_reuses_its_revision_and_changes_increment_it() {
        let directory = tempfile::tempdir().unwrap();
        let mut facts = Snapshot {
            workload: WorkloadFacts {
                profile: WASM_PROFILE.into(),
                artifact_digest: vec![5; 32].into(),
                ..Default::default()
            },
            capabilities: CapabilityFacts::default(),
            host: HostFacts {
                isolation_profile: "wasm".into(),
                ..Default::default()
            },
        };
        let id = "1.precheck@example.test";
        let principal = principal_id("precheck@example.test", "member");
        let snapshot = |facts: &Snapshot| {
            persisted_state(directory.path(), id.into(), principal.clone(), facts).unwrap()
        };
        let first = snapshot(&facts);
        assert_eq!(first.revision, 1);
        assert_eq!(snapshot(&facts), first);
        facts
            .capabilities
            .requested_capabilities
            .push(RequestedCapability {
                capability_id: "net.https".into(),
                optional_request: false,
            });
        let next = snapshot(&facts);
        assert_eq!(next.revision, 2);
        assert_ne!(next.actr_state_digest, first.actr_state_digest);
        assert_eq!(snapshot(&facts), next);
        facts.workload.artifact_digest = vec![10; 32].into();
        assert_eq!(snapshot(&facts).revision, 3);
        assert!(persisted_state(directory.path(), id.into(), "ab".repeat(32), &facts).is_err());
        let another = persisted_state(
            directory.path(),
            "2.precheck@example.test".into(),
            principal,
            &facts,
        )
        .unwrap();
        assert_eq!(another.revision, 1);
    }

    #[test]
    fn wasm_catalog_and_snapshots_include_effective_implicit_capabilities() {
        let catalog = wasm_catalog();
        for name in [
            actr_pack::egress::HTTP_CAPABILITY,
            WASM_DATA_STREAM_CAPABILITY,
            WASM_LEGACY_RPC_CAPABILITY,
            WASM_GUEST_LOG_CAPABILITY,
        ] {
            assert_eq!(
                catalog.capabilities.get(name),
                Some(&cfg!(feature = "wasm-engine")),
                "missing implicit WASM capability {name} in wasm_catalog()"
            );
        }

        let mut manifest = actr_pack::ActrPackageManifest::from_toml(include_str!(
            "../../../actr-pack/tests/fixtures/registration-v2.toml"
        ))
        .unwrap();
        manifest.host.required_capabilities = vec!["actr.receive".into()];

        let scoped = Snapshot::package(&manifest, [1; 32], None, true);
        let scoped_caps: Vec<(&str, bool)> = scoped
            .capabilities
            .requested_capabilities
            .iter()
            .map(|c| (c.capability_id.as_str(), c.optional_request))
            .collect();
        assert_eq!(
            scoped_caps,
            vec![
                ("actr.receive", false),
                (WASM_DATA_STREAM_CAPABILITY, false),
            ]
        );

        let unscoped = Snapshot::package(&manifest, [1; 32], None, false);
        let unscoped_caps: Vec<(&str, bool)> = unscoped
            .capabilities
            .requested_capabilities
            .iter()
            .map(|c| (c.capability_id.as_str(), c.optional_request))
            .collect();
        assert_eq!(
            unscoped_caps,
            vec![
                ("actr.receive", false),
                (WASM_DATA_STREAM_CAPABILITY, false),
                (WASM_GUEST_LOG_CAPABILITY, false),
                (WASM_LEGACY_RPC_CAPABILITY, false),
            ]
        );

        let mut keel_manifest = manifest;
        keel_manifest.workload.profile = KEEL_PROFILE.into();
        keel_manifest.host.required_capabilities = vec!["service.call".into()];
        let keel = Snapshot::package(&keel_manifest, [2; 32], Some(vec![]), false);
        let keel_caps: Vec<&str> = keel
            .capabilities
            .requested_capabilities
            .iter()
            .map(|c| c.capability_id.as_str())
            .collect();
        assert_eq!(keel_caps, vec!["service.call"]);
    }

    #[test]
    fn proof_expiry_advances_monotonically_within_ttl_and_rejects_exhausted_bounds() {
        let latest = AtomicU64::new(0);
        let now = 1_000_000;
        let cred_expiry = now + MAX_PROOF_TTL_MS + 10_000;

        let first = next_proof_expiry(&latest, now, cred_expiry).unwrap();
        let second = next_proof_expiry(&latest, now, cred_expiry).unwrap();
        assert_eq!(first, now + 30_000);
        assert_eq!(second, first + 1);

        // Credential expiry tighter than MAX_PROOF_TTL_MS caps the proof expiry.
        let tight = AtomicU64::new(0);
        let capped = next_proof_expiry(&tight, now, now + 5_000).unwrap();
        assert_eq!(capped, now + 5_000);
        assert_eq!(
            next_proof_expiry(&tight, now, now + 5_000)
                .unwrap_err()
                .code(),
            "UNAUTHENTICATED"
        );

        // Expired credentials or saturated atomics are rejected cleanly.
        assert_eq!(
            next_proof_expiry(&AtomicU64::new(0), now, now)
                .unwrap_err()
                .code(),
            "UNAUTHENTICATED"
        );
        assert_eq!(
            next_proof_expiry(&AtomicU64::new(u64::MAX), now, cred_expiry)
                .unwrap_err()
                .code(),
            "UNAUTHENTICATED"
        );
    }
}
