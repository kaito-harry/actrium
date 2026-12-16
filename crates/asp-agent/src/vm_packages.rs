//! Stage an authenticated VM Service download. The caller controls the
//! destination directory, pins the origin and CA, and authenticates the task.
use crate::{PACKAGE_DOWNLOAD_TIMEOUT, asp_client, stage_download};
use actr_pack::oci::{
    CONTAINER_PROFILE, OciLimits,
    resources::{LocalPackage, ResourceLimits},
};
use actr_protocol::verifier::decode_digest;
use anyhow::{Context, Result, anyhow, ensure};
use asp_protocol::{Artifact, Deployment, artifact::verify_artifact};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use ed25519_dalek::VerifyingKey;
use reqwest::{StatusCode, Url};
use std::{fs, io::ErrorKind, os::unix::fs::PermissionsExt, path::Path};
use tempfile::NamedTempFile;

fn package_url(origin: &str, href: &str, artifact: &Artifact) -> Result<Url> {
    let base = Url::parse(origin).map_err(|_| anyhow!("invalid package origin"))?;
    ensure!(
        base.scheme() == "https"
            && base.domain().is_some()
            && base.port() != Some(0)
            && base.origin().ascii_serialization() == origin,
        "expected a canonical HTTPS package origin"
    );
    asp_protocol::artifact::validate_digest(&artifact.sha256)?;
    // Compare the wire spelling before URL parsing can normalize dot segments,
    // credentials, escaped separators, trailing fragments or extra query pairs.
    let expected = format!("{origin}/actr/packages/artifact?sha256={}", artifact.sha256);
    ensure!(href == expected, "unapproved package reference");
    Ok(Url::parse(&expected)?)
}

fn publisher(artifact: &Artifact) -> Result<VerifyingKey> {
    ensure!(
        artifact.public_key.len() == 44,
        "invalid Publisher key size"
    );
    let bytes: [u8; 32] = STANDARD
        .decode(&artifact.public_key)?
        .try_into()
        .map_err(|_| anyhow!("invalid Publisher public key"))?;
    let key = VerifyingKey::from_bytes(&bytes)?;
    ensure!(
        !key.is_weak() && actr_pack::compute_key_id(&bytes) == artifact.key_id,
        "invalid Publisher identity"
    );
    Ok(key)
}

fn verify(
    staged: NamedTempFile,
    profile: &str,
    service: &Artifact,
    key: &VerifyingKey,
    limit: u64,
) -> Result<tempfile::TempPath> {
    let file = staged.as_file();
    file.set_permissions(fs::Permissions::from_mode(0o400))?;
    file.sync_all()?;
    let path = staged.into_temp_path();
    if profile == CONTAINER_PROFILE {
        // LocalPackage checks the assigned digest and Publisher signature while
        // leaving model resources in the single read-only archive.
        let archive = LocalPackage::verify(
            fs::File::open(&path)?,
            key,
            decode_digest(&service.sha256).context("invalid Service digest")?,
            ResourceLimits {
                oci: OciLimits {
                    archive_bytes: limit,
                    ..OciLimits::default()
                },
                staging_bytes: limit,
                resource_bytes: limit,
            },
            path.parent().context("missing staging directory")?,
            || Ok(()),
        )?;
        let manifest = archive.package().manifest();
        ensure!(
            manifest.actr_type() == service.actor_type && manifest.workload.profile == profile,
            "unexpected Service identity or profile"
        );
    } else {
        verify_artifact(&path, service, Some(profile))?;
    }
    Ok(path)
}

pub(super) async fn fetch(
    deployment: &Deployment,
    origin: &str,
    ca: &Path,
    destination: &Path,
) -> Result<()> {
    let service = &deployment.package.service;
    let profile = deployment.package.profile.as_str();
    ensure!(
        matches!(
            profile,
            CONTAINER_PROFILE | "actr.native/1" | "actr.component/1"
        ),
        "unsupported VM Service profile"
    );
    let url = package_url(origin, &deployment.service_href, service)?;
    let key = publisher(service)?;
    let limit = deployment.storage_bytes.min(actr_pack::MAX_ARCHIVE_BYTES);
    ensure!(limit > 0, "missing package storage budget");
    let parent = destination
        .parent()
        .context("missing destination directory")?;
    let dir = parent.symlink_metadata()?;
    ensure!(
        dir.is_dir()
            && dir.permissions().mode() & 0o022 == 0
            && destination
                .symlink_metadata()
                .is_err_and(|e| e.kind() == ErrorKind::NotFound),
        "package destination must be new and in a protected directory"
    );
    // Never use the enrolled Agent's client certificate or ambient system roots.
    let client = asp_client(ca, true, None).map_err(|_| anyhow!("invalid package TLS settings"))?;
    let response = client
        .get(url)
        .timeout(PACKAGE_DOWNLOAD_TIMEOUT)
        .send()
        .await
        .map_err(|_| anyhow!("package request failed"))?;
    ensure!(
        response.status() == StatusCode::OK,
        "package request rejected"
    );
    let staged = stage_download(response, destination, limit)
        .await
        .map_err(|_| anyhow!("package transfer failed or exceeded its byte budget"))?;
    let service = service.clone();
    let profile = profile.to_owned();
    let path = tokio::task::spawn_blocking(move || verify(staged, &profile, &service, &key, limit))
        .await
        .map_err(|_| anyhow!("package verification interrupted"))?
        .map_err(|_| anyhow!("package verification failed"))?;
    // Only this awaiting task may publish. Cancellation during verification
    // drops the temporary path even if the blocking verifier is still running.
    path.persist_noclobber(destination)
        .map_err(|_| anyhow!("cannot publish verified package"))?;
    fs::File::open(parent)?.sync_all()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{fetch_vm_package, tests::tls_package_response};
    use actr_pack::oci::pack_oci_package;
    use ed25519_dalek::SigningKey;
    use serde_json::{Value, json};
    use sha2::{Digest, Sha256};
    use std::{io::Cursor, os::unix::fs::MetadataExt};

    fn append(tar: &mut tar::Builder<fs::File>, name: &str, bytes: &[u8]) {
        let mut h = tar::Header::new_ustar();
        h.set_size(bytes.len() as u64);
        h.set_mode(0o644);
        tar.append_data(&mut h, name, bytes).unwrap();
    }

    fn fixture() -> (Vec<u8>, Deployment) {
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir(dir.path().join("bin")).unwrap();
        let mut tar =
            tar::Builder::new(fs::File::create(dir.path().join("bin/service.oci.tar")).unwrap());
        let mut blob = |media: &str, b: &[u8]| -> Value {
            let sha = hex::encode(Sha256::digest(b));
            append(&mut tar, &format!("blobs/sha256/{sha}"), b);
            json!({"digest":format!("sha256:{sha}"),"size":b.len(),"mediaType":format!("application/vnd.oci.image.{media}")})
        };
        let layer = blob("layer.v1.tar", &[0; 1024]);
        let config=blob("config.v1+json",&serde_json::to_vec(&json!({
            "os":"linux","architecture":"amd64","rootfs":{"type":"layers","diff_ids":[layer["digest"]]}
        })).unwrap());
        let descriptor = blob(
            "manifest.v1+json",
            &serde_json::to_vec(&json!({
                "schemaVersion":2,"config":config,"layers":[layer]
            }))
            .unwrap(),
        );
        append(
            &mut tar,
            "index.json",
            &serde_json::to_vec(&json!({
                "schemaVersion":2,"manifests":[descriptor]
            }))
            .unwrap(),
        );
        append(&mut tar, "oci-layout", br#"{"imageLayoutVersion":"1.0.0"}"#);
        tar.finish().unwrap();
        fs::create_dir(dir.path().join("resources")).unwrap();
        fs::write(dir.path().join("resources/weights"), b"synthetic weights").unwrap();
        let key = SigningKey::from_bytes(&[15; 32]);
        let pk = key.verifying_key().to_bytes();
        let manifest=serde_json::from_value(json!({
            "format":"actr-package/2",
            "actr":{"publisher":"example.org","name":"service","version":"1.0.0"},
            "workload":{"profile":CONTAINER_PROFILE,"entry":"bin/service.oci.tar","oci":{
                "digest":descriptor["digest"],"platform":"linux/amd64","ipc":"actr.oci-ipc/1","args":["/app/service"]}},
            "host":{"profile":"actr.oci-host/1","api":"1.0.0"},
            "signature":{"algorithm":"ed25519","key-id":"placeholder"},
            "files":[
                {"path":"bin/service.oci.tar","role":"workload","media-type":"application/x-tar","size":0,"sha256":"0".repeat(64)},
                {"path":"resources/weights","role":"resource","media-type":"application/octet-stream","size":0,"sha256":"0".repeat(64)}
            ]
        })).unwrap();
        let data = pack_oci_package(
            manifest,
            dir.path(),
            &key,
            Cursor::new(Vec::new()),
            OciLimits::default(),
        )
        .unwrap()
        .into_inner();
        let deployment=serde_json::from_value(json!({
            "realm":"demo@example.org","issuer":"https://example.org","signaling":"wss://example.org","ice_urls":[],
            "open_join":false,"profile_sequence":1,"service_href":"",
            "cpu_millis":1,"storage_bytes":data.len(),"memory_bytes":1024,
            "package":{"name":"service","profile":CONTAINER_PROFILE,"service":{
                "sha256":hex::encode(Sha256::digest(&data)), "public_key":STANDARD.encode(pk),
                "key_id":actr_pack::compute_key_id(&pk),"actor_type":"example.org/service@1.0.0"
            }}
        })).unwrap();
        (data, deployment)
    }

    fn href(origin: &str, d: &Deployment) -> String {
        format!(
            "{origin}/actr/packages/artifact?sha256={}",
            d.package.service.sha256
        )
    }

    #[test]
    fn origin_and_exact_deployment_href_are_independently_required() {
        let (_, d) = fixture();
        let origin = "https://packages.example";
        let approved = href(origin, &d);
        let service = &d.package.service;
        package_url(origin, &approved, service).unwrap();
        for invalid in [
            approved.replace("https:", "http:"),
            approved.replace("packages.example", "other.example"),
            approved.replace("packages.example", "user@packages.example"),
            approved.replace("/actr/", "/other/../actr/"),
            approved.replace("sha256=", "sha256=1"),
            format!("{approved}#fragment"),
            format!("{approved}&sha256={}", service.sha256),
            format!("{origin}/packages/{}.actr", service.sha256),
        ] {
            assert!(package_url(origin, &invalid, service).is_err());
        }
        for invalid in [
            "http://packages.example",
            "https://packages.example/",
            "https://name@packages.example",
            "https://packages.example:0",
            "https://packages.example/query",
        ] {
            assert!(package_url(invalid, &href(invalid, &d), service).is_err());
        }
    }

    #[tokio::test]
    async fn signed_oci_download_is_private_and_never_clobbers() -> Result<()> {
        let (data, mut deployment) = fixture();
        let (pem, origin, server) = tls_package_response(data.clone(), data.len(), false).await;
        deployment.service_href = href(&origin, &deployment);
        let dir = tempfile::tempdir()?;
        let file = dir.path().join("new.actr");
        let ca = dir.path().join("ca.pem");
        fs::write(&ca, pem)?;
        fetch_vm_package(&deployment, &origin, &ca, &file).await?;
        server.await?;
        let md = file.symlink_metadata()?;
        assert_eq!(md.mode() & 0o7777, 0o400);
        assert_eq!(md.nlink(), 1);
        assert_eq!(md.uid(), ca.metadata()?.uid());
        assert_eq!(fs::read(&file)?, data);
        assert!(
            fetch_vm_package(&deployment, &origin, &ca, &file)
                .await
                .is_err()
        );
        assert_eq!(md.ino(), file.metadata()?.ino());
        assert_eq!(fs::read_dir(dir.path())?.count(), 2);
        Ok(())
    }

    #[tokio::test]
    async fn separate_ca_and_publisher_identity_are_mandatory() -> Result<()> {
        let (data, mut deployment) = fixture();
        let (pem, origin, server) = tls_package_response(data.clone(), data.len(), false).await;
        let dir = tempfile::tempdir()?;
        let file = dir.path().join("new.actr");
        let ca = dir.path().join("ca.pem");
        deployment.service_href = href(&origin, &deployment);
        fs::write(&ca, pem)?;
        let mut bad_key = deployment.clone();
        bad_key.package.service.key_id.push('0');
        assert!(
            fetch_vm_package(&bad_key, &origin, &ca, &file)
                .await
                .is_err()
        );
        let wrong = rcgen::generate_simple_self_signed(vec!["localhost".into()])?;
        fs::write(&ca, wrong.cert.pem())?;
        let failure = fetch_vm_package(&deployment, &origin, &ca, &file)
            .await
            .unwrap_err();
        assert_eq!(failure.to_string(), "package request failed");
        assert!(!file.exists());
        server.await?;
        Ok(())
    }

    #[tokio::test]
    async fn invalid_download_does_not_publish_any_partial_file() -> Result<()> {
        let (data, d) = fixture();
        let dir = tempfile::tempdir()?;
        let ca = dir.path().join("ca.pem");
        let file = dir.path().join("new.actr");
        for case in [
            "digest",
            "actor",
            "profile",
            "signature",
            "truncated",
            "oversize",
            "redirect",
        ] {
            let mut deployment = d.clone();
            let mut bytes = data.clone();
            match case {
                "digest" => deployment.package.service.sha256 = "a".repeat(64),
                "actor" => deployment.package.service.actor_type = "example.org/other@1.0.0".into(),
                "profile" => deployment.package.profile = "actr.native/1".into(),
                "signature" => {
                    let other = SigningKey::from_bytes(&[42; 32]).verifying_key().to_bytes();
                    deployment.package.service.key_id = actr_pack::compute_key_id(&other);
                    deployment.package.service.public_key = STANDARD.encode(other);
                }
                "truncated" => bytes.truncate(bytes.len() / 2),
                "oversize" => deployment.storage_bytes -= 1,
                "redirect" => {}
                _ => unreachable!(),
            }
            let (pem, origin, server) =
                tls_package_response(bytes, data.len(), case == "redirect").await;
            fs::write(&ca, pem)?;
            deployment.service_href = href(&origin, &deployment);
            let failure = fetch_vm_package(&deployment, &origin, &ca, &file)
                .await
                .unwrap_err();
            assert!(!format!("{failure:#}").contains(&origin), "{case}");
            server.await?;
            assert_eq!(fs::read_dir(dir.path())?.count(), 1, "{case}");
            assert!(!file.exists(), "{case}");
        }
        Ok(())
    }
}
