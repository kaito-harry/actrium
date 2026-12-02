#![cfg(unix)]

use std::collections::BTreeMap;
use std::os::unix::fs::PermissionsExt;
use std::process::Command;

use actr_pack::{ActorPackOptions, ActorPackageManifest, pack_actor_package};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use ed25519_dalek::SigningKey;
use serde_json::Value;

#[test]
fn ordinary_publish_uploads_and_reuses_a_verified_package() {
    let dir = tempfile::tempdir().unwrap();
    let bin = dir.path().join("bin");
    std::fs::create_dir(&bin).unwrap();
    let ssh = bin.join("ssh");
    std::fs::write(
        &ssh,
        "#!/bin/sh\nexec \"$FAKE_ACTR_PATH\" pkg publish --internal-receive\n",
    )
    .unwrap();
    std::fs::set_permissions(&ssh, std::fs::Permissions::from_mode(0o755)).unwrap();

    let key = SigningKey::from_bytes(&[17; 32]);
    let mut manifest = ActorPackageManifest::from_toml(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../actr-pack/tests/fixtures/registration-v2.toml"
    )))
    .unwrap();
    manifest.workload.profile = "actr.native/1".into();
    manifest.workload.entry = "bin/example.so".into();
    manifest.files[0].path = manifest.workload.entry.clone();
    manifest.files[0].media_type = "application/octet-stream".into();
    let bytes = pack_actor_package(&ActorPackOptions {
        manifest,
        signing_key: key.clone(),
        payloads: BTreeMap::from([("bin/example.so".into(), b"native payload".to_vec())]),
    })
    .unwrap();
    let package = dir.path().join("service.actr");
    std::fs::write(&package, &bytes).unwrap();
    let public_key = dir.path().join("publisher.json");
    std::fs::write(
        &public_key,
        serde_json::json!({
            "public_key": STANDARD.encode(key.verifying_key().to_bytes())
        })
        .to_string(),
    )
    .unwrap();
    let store = dir.path().join("store");
    let target = format!("ssh://operator@example.invalid{}", store.display());
    let path = std::env::join_paths(std::iter::once(bin).chain(std::env::split_paths(
        &std::env::var_os("PATH").unwrap_or_default(),
    )))
    .unwrap();
    let publish = || {
        let output = Command::new(env!("CARGO_BIN_EXE_actr"))
            .args(["pkg", "publish", "--package"])
            .arg(&package)
            .arg("--pubkey")
            .arg(&public_key)
            .arg("--to")
            .arg(&target)
            .env("PATH", &path)
            .env("FAKE_ACTR_PATH", env!("CARGO_BIN_EXE_actr"))
            .env("RUST_LOG", "off")
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        serde_json::from_slice::<Value>(&output.stdout).unwrap()
    };
    let first = publish();
    assert_eq!(first["transferred_bytes"], bytes.len());
    let second = publish();
    assert_eq!(second["transferred_bytes"], 0);
    assert_eq!(first["sha256"], second["sha256"]);
    let store = actr_pack::oci::delta::Store::new(store);
    let index = store.index(first["sha256"].as_str().unwrap()).unwrap();
    let mut assembled = Vec::new();
    store.assemble(&index, &mut assembled).unwrap();
    assert_eq!(assembled, bytes);
}
