//! Operator-approved, pool-local OCI releases. No filesystem locator or
//! download instruction is accepted in a release. The signed Profile URL
//! participates in the identity check only.
use crate::{Artifact, Deployment, Package, Resources, artifact::validate_digest};
use actr_pack::{
    ActrPackageManifest, DEFAULT_MAX_VERIFIED_ENTRY_BYTES, MAX_ARCHIVE_BYTES,
    MAX_REGISTRATION_MANIFEST_BYTES, compute_key_id,
    egress::{ACTR_CALL_CAPABILITY, HTTP_CAPABILITY, HTTPS_CAPABILITY, PRIVACY_CONTRACT_PATH},
    oci::{ACTR_RECEIVE, CONTAINER_PROFILE, DATA_READ_ONLY, GPU_CUDA},
    realm::check_realm_pair,
    verify_actr_package,
};
use actr_protocol::{
    ActrType,
    app_profile::jcs,
    signed_json,
    uri::{ActrUri, parse_realm_name},
    verifier::hash_bytes,
};
use anyhow::{Context, Result, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Deserializer, Serialize, de::DeserializeOwned};
use serde_json::json;
use uuid::Uuid;

const DOMAIN: &str = "actrium/asp-local-release/1";
const MAX_VALIDITY_MS: u64 = 86_400_000;
#[cfg(test)]
const MODEL_INDEX: &str = "resources/model-files.sha256";

// Ordinary ASP structures tolerate extensions. A signed placement must
// bind the exact fields understood by both issuer and relying party.
fn strict<'de, D: Deserializer<'de>, T: DeserializeOwned + Serialize>(d: D) -> Result<T, D::Error> {
    use serde::de::Error;
    let value = signed_json::deserialize(d)?;
    let parsed: T = serde_json::from_value(value.clone()).map_err(D::Error::custom)?;
    if serde_json::to_value(&parsed).map_err(D::Error::custom)? != value {
        return Err(D::Error::custom("unexpected local release fields"));
    }
    Ok(parsed)
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Release {
    pub audience: String,
    pub pool_id: Uuid,
    pub issued_ms: u64,
    pub expires_ms: u64,
    pub policy: String,
    pub public_only: bool,
    #[serde(deserialize_with = "strict")]
    pub package: Package,
    pub size: u64,
    #[serde(deserialize_with = "strict")]
    pub resources: Resources,
    pub manifest_sha256: String,
    pub oci_sha256: String,
    pub model_sha256: String,
    pub hardware_profile_sha256: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedRelease {
    pub release: Release,
    pub signature: String,
}

/// Borrow the authenticated selection so it cannot be edited between checks.
pub struct VerifiedRelease<'a>(&'a Release);

fn digest(value: &str) -> Result<()> {
    validate_digest(value)?;
    ensure!(value.bytes().any(|v| v != b'0'), "missing release digest");
    Ok(())
}

fn publisher(artifact: &Artifact) -> Result<VerifyingKey> {
    digest(&artifact.sha256)?;
    let ty = ActrType::from_string_repr(&artifact.actor_type)?;
    ty.validate()?;
    ensure!(
        ty.to_string_repr() == artifact.actor_type,
        "noncanonical Actor type"
    );
    ensure!(
        artifact.public_key.len() == 44,
        "invalid Publisher key length"
    );
    let bytes: [u8; 32] = STANDARD
        .decode(&artifact.public_key)?
        .try_into()
        .map_err(|_| anyhow::anyhow!("invalid Publisher key"))?;
    let key = VerifyingKey::from_bytes(&bytes)?;
    ensure!(
        !key.is_weak() && compute_key_id(&bytes) == artifact.key_id,
        "invalid Publisher identity"
    );
    Ok(key)
}

impl Release {
    fn front(&self) -> Result<&Artifact> {
        self.package.front.as_ref().context("missing local Front")
    }

    pub fn signing_input(&self) -> Result<Vec<u8>> {
        ensure!(
            self.public_only
                && !self.pool_id.is_nil()
                && ActrUri::from_domain(&self.audience)?.domain() == self.audience
                && self.issued_ms > 0
                && self.expires_ms > self.issued_ms
                && self.expires_ms - self.issued_ms <= MAX_VALIDITY_MS,
            "invalid local release scope or validity"
        );
        for tag in [&self.package.name, &self.policy] {
            ensure!(
                (1..=128).contains(&tag.len())
                    && tag.as_bytes()[0].is_ascii_alphanumeric()
                    && tag
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b)),
                "invalid local package or policy name"
            );
        }
        let r = self.resources;
        // JCS encodes numbers as doubles. All signed integer fields must
        // be exactly representable and remain distinct under serialization.
        ensure!(
            (1..=MAX_ARCHIVE_BYTES).contains(&self.size)
                && self.size <= r.storage_bytes
                && [
                    self.expires_ms,
                    r.cpu_millis,
                    r.memory_bytes,
                    r.storage_bytes
                ]
                .into_iter()
                .all(|n| n > 0 && n < 1 << 53),
            "invalid local release budget"
        );
        for d in [
            &self.manifest_sha256,
            &self.oci_sha256,
            &self.model_sha256,
            &self.hardware_profile_sha256,
        ] {
            digest(d)?;
        }
        let front = self.front()?;
        let service = &self.package.service;
        ensure!(
            self.package.profile == CONTAINER_PROFILE
                && self.package.publisher_id.is_none()
                && front.actor_type != service.actor_type
                && front.sha256 != service.sha256,
            "invalid pool-local package selection"
        );
        publisher(service)?;
        publisher(front)?;
        Ok(jcs(&json!([DOMAIN, self])).into_bytes())
    }

    pub fn digest(&self) -> Result<[u8; 32]> {
        Ok(hash_bytes(&self.signing_input()?))
    }

    pub fn sign(self, operator: &SigningKey) -> Result<SignedRelease> {
        let signature = hex::encode(operator.sign(&self.signing_input()?).to_bytes());
        Ok(SignedRelease {
            release: self,
            signature,
        })
    }
}

impl SignedRelease {
    /// The operator key, pool and audience come from local trust settings.
    /// Select the authorized policy and hardware profile independently.
    pub fn verify(
        &self,
        operator: &VerifyingKey,
        expected_pool: Uuid,
        audience: &str,
        now_ms: u64,
    ) -> Result<VerifiedRelease<'_>> {
        let r = &self.release;
        ensure!(
            !operator.is_weak()
                && r.pool_id == expected_pool
                && r.audience == audience
                && (r.issued_ms..r.expires_ms).contains(&now_ms),
            "untrusted, expired or unrelated local release"
        );
        ensure!(
            self.signature.len() == 128
                && self
                    .signature
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
            "noncanonical operator signature"
        );
        operator.verify_strict(
            &r.signing_input()?,
            &Signature::from_slice(&hex::decode(&self.signature)?)?,
        )?;
        Ok(VerifiedRelease(r))
    }
}

impl<'a> VerifiedRelease<'a> {
    pub fn release(&self) -> &'a Release {
        self.0
    }

    /// Use the digest and length measured from the same handle used for launch.
    pub fn verify_archive(&self, sha256: [u8; 32], size: u64) -> Result<()> {
        ensure!(
            self.0.size == size && self.0.package.service.sha256 == hex::encode(sha256),
            "wrong local archive"
        );
        Ok(())
    }

    /// Verify detached Service metadata and a complete, independently signed
    /// Front. The worker still verifies the archive and every model resource.
    pub fn verify_metadata(
        &self,
        raw_manifest: &[u8],
        manifest_sig: &[u8],
        front_archive: &[u8],
    ) -> Result<ActrPackageManifest> {
        let r = self.0;
        let service = &r.package.service;
        let front = r.front()?;
        ensure!(
            raw_manifest.len() <= MAX_REGISTRATION_MANIFEST_BYTES
                && hex::encode(hash_bytes(raw_manifest)) == r.manifest_sha256
                && front_archive.len() <= DEFAULT_MAX_VERIFIED_ENTRY_BYTES
                && hex::encode(hash_bytes(front_archive)) == front.sha256,
            "local metadata digest mismatch"
        );
        publisher(service)?.verify_strict(raw_manifest, &Signature::from_slice(manifest_sig)?)?;
        let m = ActrPackageManifest::from_toml(std::str::from_utf8(raw_manifest)?)?;
        let oci = m.workload.oci.as_ref().context("missing OCI descriptor")?;
        let mut caps = m.host.required_capabilities.clone();
        caps.sort_unstable();
        ensure!(
            m.actr_type() == service.actor_type
                && m.signature.key_id == service.key_id
                && m.workload.profile == CONTAINER_PROFILE
                && oci.digest.strip_prefix("sha256:") == Some(r.oci_sha256.as_str())
                && oci.env.is_empty()
                && m.dependencies.is_empty()
                && m.workload.config.is_empty()
                && m.workload.http.is_empty()
                && caps == [ACTR_RECEIVE, DATA_READ_ONLY, GPU_CUDA],
            "different Service identity, OCI descriptor or grants"
        );
        let declared = m
            .files
            .iter()
            .try_fold(raw_manifest.len() as u64 + 64, |total, f| {
                total.checked_add(f.size).context("size overflow")
            })?;
        ensure!(
            declared < r.size
                && m.files
                    .iter()
                    .any(|f| f.role == "contract" && f.path == PRIVACY_CONTRACT_PATH)
                && m.files
                    .iter()
                    .filter(|f| f.role == "resource"
                        && f.media_type == "application/octet-stream"
                        && f.sha256 == r.model_sha256
                        && (1..=1_048_576).contains(&f.size))
                    .count()
                    == 1
                && m.files.iter().any(|f| f.role == "resource"
                    && f.sha256 != r.model_sha256
                    && f.media_type == "application/octet-stream"
                    && f.size > 0),
            "missing or inconsistent resource inventory"
        );
        let f = verify_actr_package(front_archive, &publisher(front)?)?.manifest;
        ensure!(
            f.actr_type() == front.actor_type
                && f.dependencies.len() == 1
                && f.dependencies
                    .get("service")
                    .is_some_and(|d| d.version == format!("={}", m.actr.version))
                && f.files
                    .iter()
                    .any(|e| e.path == "manifest.lock.toml" && e.role == "lock" && e.size > 0)
                && f.workload.config.is_empty()
                && f.workload.http.is_empty()
                && !f
                    .host
                    .required_capabilities
                    .iter()
                    .chain(&f.host.optional_capabilities)
                    .any(|c| matches!(
                        c.as_str(),
                        HTTP_CAPABILITY | HTTPS_CAPABILITY | ACTR_CALL_CAPABILITY
                    )),
            "invalid local Front or external grants"
        );
        check_realm_pair(&m, &f)?;
        Ok(m)
    }

    /// Match the authenticated App Profile to one digest-addressed Service.
    /// A fetch still requires a separately provisioned origin and trust anchor.
    pub fn verify_deployment(&self, d: &Deployment, expected_href: &str) -> Result<()> {
        let r = self.0;
        ensure!(
            d.profile_sequence > 0
                && parse_realm_name(&d.realm)?.domain() == r.audience
                && d.service_href == expected_href
                && serde_json::to_value(&d.package)? == serde_json::to_value(&r.package)?
                && Resources::from_deployment(d) == r.resources
                && d.dependencies.is_empty()
                && d.public_https.is_empty()
                && d.http_terminals.is_empty()
                && d.workload_config.is_empty(),
            "deployment differs from approved local release"
        );
        let digest = &r.package.service.sha256;
        let reference = expected_href
            .strip_prefix("https://")
            .context("HTTPS package reference required")?;
        let host = reference
            .strip_suffix(&format!("/packages/{digest}.actr"))
            .or_else(|| reference.strip_suffix(&format!("/actr/packages/artifact?sha256={digest}")))
            .context("invalid package reference")?;
        let host = if let Some((domain, port)) = host.split_once(':') {
            let number = port.parse::<u16>()?;
            ensure!(number > 0 && number.to_string() == port, "invalid ASP port");
            domain
        } else {
            host
        };
        ensure!(
            ActrUri::from_domain(host)?.domain() == host,
            "invalid ASP authority"
        );
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use actr_pack::{ActrPackOptions, pack_actr_package};
    use std::collections::BTreeMap;

    const DOMAIN_NAME: &str = "local.example";
    const PROTO: &str = "proto/example.proto";
    const NOW: u64 = 100_000_000;

    fn operator() -> SigningKey {
        SigningKey::from_bytes(&[1; 32])
    }
    fn service_key() -> SigningKey {
        SigningKey::from_bytes(&[2; 32])
    }
    fn front_key() -> SigningKey {
        SigningKey::from_bytes(&[3; 32])
    }
    fn artifact(name: &str, key: &SigningKey, hash: [u8; 32]) -> Artifact {
        let pk = key.verifying_key().to_bytes();
        Artifact {
            sha256: hex::encode(hash),
            actor_type: format!("example.org/{name}@1.0.0"),
            public_key: STANDARD.encode(pk),
            key_id: compute_key_id(&pk),
        }
    }
    fn entry(path: &str, role: &str, media: &str) -> serde_json::Value {
        json!({"path":path, "role":role, "media-type":media, "size":path.len(),
            "sha256":hex::encode(hash_bytes(path.as_bytes()))})
    }
    fn front(mutate: impl FnOnce(&mut ActrPackageManifest)) -> Vec<u8> {
        let mut manifest: ActrPackageManifest=serde_json::from_value(json!({
            "format":"actr-package/2",
            "actr":{"publisher":"example.org","name":"ui","version":"1.0.0"},
            "workload":{"profile":"keel.guest/1","entry":"guest.js",
                "keel":{"runtime":"js","guest-api":"keel.guest/1"}},
            "host":{"profile":"actr.host/1","api":"1.0.0","required-capabilities":["service.call"]},
            "dependencies":{"service":{"actr":"example.org/inference","version":"=1.0.0","contract":PROTO}},
            "signature":{"algorithm":"ed25519","key-id":"placeholder"},
            "files":[entry("guest.js","workload","text/javascript"),entry(PROTO,"contract","text/plain"),
                entry("manifest.lock.toml","lock","application/toml")]
        })).unwrap();
        mutate(&mut manifest);
        let payloads = manifest
            .files
            .iter()
            .map(|e| (e.path.clone(), e.path.as_bytes().to_vec()))
            .collect();
        pack_actr_package(&ActrPackOptions {
            manifest,
            payloads,
            signing_key: front_key(),
        })
        .unwrap()
    }
    fn fixture() -> (Release, ActrPackageManifest, Vec<u8>) {
        let bytes = front(|_| {});
        let service = artifact("inference", &service_key(), [9; 32]);
        let oci_sha256 = "ab".repeat(32);
        let manifest:ActrPackageManifest=serde_json::from_value(json!({
            "format":"actr-package/2",
            "actr":{"publisher":"example.org","name":"inference","version":"1.0.0"},
            "workload":{"profile":CONTAINER_PROFILE,"entry":"bin/test.oci.tar","rpc-contract":PROTO,
                "oci":{"digest":format!("sha256:{oci_sha256}"),"platform":"linux/amd64",
                    "ipc":"actr.oci-ipc/1","args":["/app/inference"]}},
            "host":{"profile":"actr.oci-host/1","api":"1.0.0",
                "required-capabilities":[GPU_CUDA,DATA_READ_ONLY,ACTR_RECEIVE]},
            "signature":{"algorithm":"ed25519","key-id":service.key_id},
            "files":[entry("bin/test.oci.tar","workload","application/x-tar"),
                entry(PROTO,"contract","text/plain"),entry(PRIVACY_CONTRACT_PATH,"contract","application/toml"),
                entry(MODEL_INDEX,"resource","application/octet-stream"),
                entry("resources/model/config.json","resource","application/octet-stream")]
        })).unwrap();
        let release = Release {
            audience: DOMAIN_NAME.into(),
            pool_id: Uuid::from_u128(12),
            issued_ms: NOW,
            expires_ms: NOW + MAX_VALIDITY_MS,
            policy: actr_protocol::verifier::compute::POLICY_VERSION.into(),
            public_only: true,
            package: Package {
                name: "example".into(),
                profile: CONTAINER_PROFILE.into(),
                service,
                front: Some(artifact("ui", &front_key(), hash_bytes(&bytes))),
                publisher_id: None,
            },
            size: 64 << 30,
            resources: Resources {
                cpu_millis: 12_000,
                memory_bytes: 68 << 30,
                storage_bytes: 120 << 30,
            },
            manifest_sha256: hex::encode(hash_bytes(manifest.to_toml().unwrap().as_bytes())),
            oci_sha256,
            model_sha256: hex::encode(hash_bytes(MODEL_INDEX.as_bytes())),
            hardware_profile_sha256: "ef".repeat(32),
        };
        (release, manifest, bytes)
    }
    fn verify(s: &SignedRelease) -> Result<VerifiedRelease<'_>> {
        s.verify(
            &operator().verifying_key(),
            Uuid::from_u128(12),
            DOMAIN_NAME,
            NOW,
        )
    }
    fn deployment(r: &Release) -> Deployment {
        Deployment {
            package: r.package.clone(),
            realm: format!("pool@{DOMAIN_NAME}"),
            issuer: format!("https://{DOMAIN_NAME}/issuer"),
            signaling: format!("wss://{DOMAIN_NAME}/signal"),
            ice_urls: vec![],
            service_href: format!(
                "https://asp.example:8443/packages/{}.actr",
                r.package.service.sha256
            ),
            dependencies: BTreeMap::new(),
            public_https: BTreeMap::new(),
            http_terminals: BTreeMap::new(),
            workload_config: Default::default(),
            generate_peer_acl: true,
            open_join: false,
            profile_sequence: 1,
            realm_profile: None,
            cpu_millis: r.resources.cpu_millis,
            memory_bytes: r.resources.memory_bytes,
            storage_bytes: r.resources.storage_bytes,
        }
    }

    #[test]
    fn verifies_independent_signatures_and_the_exact_local_artifact() {
        let (r, m, f) = fixture();
        let signed = r.clone().sign(&operator()).unwrap();
        let wire = serde_json::to_vec(&signed).unwrap();
        let decoded: SignedRelease = serde_json::from_slice(&wire).unwrap();
        let v = verify(&decoded).unwrap();
        assert_eq!(v.release().digest().unwrap(), r.digest().unwrap());
        let raw = m.to_toml().unwrap();
        let sig = service_key().sign(raw.as_bytes()).to_bytes();
        assert_eq!(v.verify_metadata(raw.as_bytes(), &sig, &f).unwrap(), m);
        assert!(
            v.verify_metadata(
                raw.as_bytes(),
                &operator().sign(raw.as_bytes()).to_bytes(),
                &f
            )
            .is_err()
        );
        assert!(v.verify_metadata(raw.as_bytes(), &sig, &f[1..]).is_err());
        assert!(
            v.verify_metadata(format!("{raw}\n").as_bytes(), &sig, &f)
                .is_err()
        );
        v.verify_archive([9; 32], r.size).unwrap();
        assert!(v.verify_archive([9; 32], r.size - 1).is_err());
        assert!(v.verify_archive([8; 32], r.size).is_err());
    }

    #[test]
    fn rejects_unknown_fields_and_ambiguous_inputs() {
        let signed = fixture().0.sign(&operator()).unwrap();
        let mut value = serde_json::to_value(&signed).unwrap();
        value["release"]["package"]["service"]["source"] = json!("file:///tmp/unsafe");
        assert!(serde_json::from_value::<SignedRelease>(value).is_err());
        let mut value = serde_json::to_value(&signed).unwrap();
        value["release"]["resources"]["extra"] = json!(false);
        assert!(serde_json::from_value::<SignedRelease>(value).is_err());
        let duplicate = serde_json::to_string(&signed)
            .unwrap()
            .replace("\"cpu_millis\":", "\"cpu_millis\":1,\"cpu_millis\":");
        assert!(serde_json::from_str::<SignedRelease>(&duplicate).is_err());
    }

    #[test]
    fn admission_trust_scope_time_and_budgets_are_mandatory() {
        let (r, _, _) = fixture();
        let s = r.clone().sign(&operator()).unwrap();
        let k = operator().verifying_key();
        assert!(
            s.verify(&service_key().verifying_key(), r.pool_id, DOMAIN_NAME, NOW)
                .is_err()
        );
        assert!(s.verify(&k, Uuid::from_u128(99), DOMAIN_NAME, NOW).is_err());
        assert!(s.verify(&k, r.pool_id, "different.example", NOW).is_err());
        for now in [NOW - 1, r.expires_ms] {
            assert!(s.verify(&k, r.pool_id, DOMAIN_NAME, now).is_err());
        }
        let changes: [fn(&mut Release); 10] = [
            |x| x.policy.push('x'),
            |x| x.size += 1,
            |x| x.resources.cpu_millis += 1,
            |x| x.package.service.sha256 = "bc".repeat(32),
            |x| x.manifest_sha256 = "bc".repeat(32),
            |x| x.oci_sha256 = "bc".repeat(32),
            |x| x.model_sha256 = "bc".repeat(32),
            |x| x.hardware_profile_sha256 = "bc".repeat(32),
            |x| x.package.front.as_mut().unwrap().actor_type = "example.org/other@1.0.0".into(),
            |x| x.expires_ms -= 1,
        ];
        for change in changes {
            let mut wrong = s.clone();
            change(&mut wrong.release);
            assert!(verify(&wrong).is_err());
        }
        let invalid: [fn(&mut Release); 12] = [
            |x| x.public_only = false,
            |x| x.package.name = "../service".into(),
            |x| x.resources.storage_bytes = x.size - 1,
            |x| x.resources.memory_bytes = 1 << 53,
            |x| x.expires_ms += 1,
            |x| x.issued_ms = x.expires_ms,
            |x| x.package.publisher_id = Some(Uuid::from_u128(7)),
            |x| x.package.front = None,
            |x| x.model_sha256 = "A0".repeat(32),
            |x| x.package.service.key_id = "bad".into(),
            |x| x.package.profile = "keel.guest/1".into(),
            |x| x.hardware_profile_sha256 = "00".repeat(32),
        ];
        for change in invalid {
            let mut wrong = r.clone();
            change(&mut wrong);
            assert!(wrong.sign(&operator()).is_err());
        }
    }

    #[test]
    fn signed_local_archive_budget_is_independent_of_storage_and_expansion() {
        let (mut release, _, _) = fixture();
        release.resources.storage_bytes = actr_pack::MAX_UNPACKED_BYTES;
        release.size = MAX_ARCHIVE_BYTES;
        let signed = release.clone().sign(&operator()).unwrap();
        let checked = verify(&signed).unwrap();
        checked.verify_archive([9; 32], MAX_ARCHIVE_BYTES).unwrap();
        assert!(
            checked
                .verify_archive([9; 32], MAX_ARCHIVE_BYTES + 1)
                .is_err()
        );

        // Exercise the receiver with a valid operator signature made without
        // the signing helper's budget checks. No large archive is allocated.
        for size in [0, MAX_ARCHIVE_BYTES + 1, actr_pack::MAX_UNPACKED_BYTES] {
            release.size = size;
            assert!(release.clone().sign(&operator()).is_err());
            let input = jcs(&json!([DOMAIN, release]));
            let signed = SignedRelease {
                release: release.clone(),
                signature: hex::encode(operator().sign(input.as_bytes()).to_bytes()),
            };
            assert!(verify(&signed).is_err());
        }
    }

    #[test]
    fn re_signed_metadata_cannot_add_egress_or_substitute_the_model_or_front() {
        let (r, m, f) = fixture();
        let check = |mut release: Release, manifest: &ActrPackageManifest, front: &[u8]| {
            let raw = manifest.to_toml().unwrap();
            release.manifest_sha256 = hex::encode(hash_bytes(raw.as_bytes()));
            release.package.front.as_mut().unwrap().sha256 = hex::encode(hash_bytes(front));
            let signed = release.sign(&operator()).unwrap();
            let signature = service_key().sign(raw.as_bytes()).to_bytes();
            assert!(
                verify(&signed)
                    .unwrap()
                    .verify_metadata(raw.as_bytes(), &signature, front)
                    .is_err()
            );
        };
        let mut other = m.clone();
        other
            .host
            .required_capabilities
            .push(HTTPS_CAPABILITY.into());
        check(r.clone(), &other, &f);
        let mut other = m.clone();
        other.files[3].sha256 = "01".repeat(32);
        check(r.clone(), &other, &f);
        let mut other = m.clone();
        other.files[1].sha256 = "01".repeat(32);
        check(r.clone(), &other, &f);
        let mut other = r.clone();
        other.oci_sha256 = "01".repeat(32);
        check(other, &m, &f);
        check(
            r.clone(),
            &m,
            &front(|f| f.dependencies.get_mut("service").unwrap().version = "^1.0.0".into()),
        );
        check(
            r,
            &m,
            &front(|f| {
                f.dependencies
                    .insert("extra".into(), f.dependencies["service"].clone());
            }),
        );
    }

    #[test]
    fn package_endpoint_is_bound_to_the_selected_digest_and_origin() {
        let signed = fixture().0.sign(&operator()).unwrap();
        let authorized = verify(&signed).unwrap();
        let mut d = deployment(authorized.release());
        let url = format!(
            "https://packages.example/actr/packages/artifact?sha256={}",
            d.package.service.sha256
        );
        d.service_href = url.clone();
        authorized.verify_deployment(&d, &url).unwrap();
        for wrong in [
            url.replace("packages.example", "substitute.example"),
            url.replace("sha256=", "id="),
            url.replace(&d.package.service.sha256, &"ff".repeat(32)),
            format!("{url}&duplicate=1"),
            format!("{url}#fragment"),
            url.replace("https://", "https://user@"),
        ] {
            d.service_href = wrong.clone();
            assert!(authorized.verify_deployment(&d, &url).is_err());
            if !wrong.contains("substitute.example") {
                assert!(authorized.verify_deployment(&d, &wrong).is_err());
            }
        }
    }

    #[test]
    fn refuses_a_changed_deployment_even_if_the_link_is_repeated() {
        let s = fixture().0.sign(&operator()).unwrap();
        let v = verify(&s).unwrap();
        let d = deployment(v.release());
        v.verify_deployment(&d, &d.service_href).unwrap();
        let changes: [fn(&mut Deployment); 7] = [
            |x| x.cpu_millis += 1,
            |x| x.memory_bytes += 1,
            |x| x.storage_bytes += 1,
            |x| x.realm = "pool@different.example".into(),
            |x| x.package.front = None,
            |x| {
                x.public_https
                    .insert("external".into(), "https://other.example".into());
            },
            |x| {
                x.workload_config.0.insert("x".into(), json!(true));
            },
        ];
        for change in changes {
            let mut wrong = d.clone();
            change(&mut wrong);
            assert!(v.verify_deployment(&wrong, &d.service_href).is_err());
        }
        for bad in [
            "http://asp.example",
            "https://user@asp.example",
            "https://asp.example?q=1",
            "https://asp.example#fragment",
            "https://asp.example/..",
            "https://asp.example/%2e%2e",
            "https://asp.example:0",
            "https://asp.example:0001",
            "file:///local",
        ] {
            let mut wrong = d.clone();
            wrong.service_href = format!("{bad}/packages/{}.actr", d.package.service.sha256);
            assert!(
                v.verify_deployment(&wrong, &wrong.service_href).is_err(),
                "{bad}"
            );
        }
        let mut wrong = d.clone();
        wrong.service_href = wrong
            .service_href
            .replace("asp.example", "different.example");
        assert!(v.verify_deployment(&wrong, &d.service_href).is_err());
    }
}
