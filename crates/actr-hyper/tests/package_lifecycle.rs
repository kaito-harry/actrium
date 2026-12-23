#![cfg(any(feature = "wasm-engine", feature = "dynclib-engine"))]

use std::collections::HashMap;
#[cfg(feature = "dynclib-engine")]
use std::path::PathBuf;
use std::sync::Arc;

use actr_hyper::test_support::{TestSignalingServer, attached_node_has_hook_observer};
use actr_hyper::{Hyper, HyperConfig, Node, StaticTrust, WorkloadPackage};
use actr_protocol::ActrType;
use ed25519_dalek::SigningKey;
use rand::rngs::OsRng;
use tempfile::TempDir;

#[cfg(all(feature = "wasm-engine", actr_wasm_fixture_available))]
#[path = "support/wasm_actr_fixture.rs"]
mod wasm_actr_fixture;

fn dev_config_with_key(dir: &TempDir, verifying_key: &ed25519_dalek::VerifyingKey) -> HyperConfig {
    HyperConfig::new(
        dir.path(),
        Arc::new(StaticTrust::new(verifying_key.to_bytes()).unwrap()),
    )
}

fn test_runtime_config(
    dir: &TempDir,
    server: &TestSignalingServer,
    name: &str,
) -> actr_config::RuntimeConfig {
    let actr_type = ActrType {
        publisher: "test-publisher".to_string(),
        name: name.to_string(),
        version: "1.0.0".to_string(),
    };

    actr_config::RuntimeConfig {
        package: actr_config::PackageInfo {
            name: name.to_string(),
            actr_type,
            description: None,
            authors: vec![],
            license: None,
        },
        signaling_url: url::Url::parse(&server.url()).unwrap(),
        realm: "test7@example.com".to_string(),
        issuer_endpoint: issuer_endpoint(server),
        verifier: None,
        realm_client_key: None,
        visible_in_discovery: true,
        acl: None,
        mailbox_path: None,
        scripts: HashMap::new(),
        webrtc: actr_config::WebRtcConfig::default(),
        observability: actr_config::ObservabilityConfig {
            filter_level: "info".to_string(),
            tracing_enabled: false,
            tracing_endpoint: "http://localhost:4317".to_string(),
            tracing_service_name: "package-lifecycle-test".to_string(),
            logs_enabled: false,
            ca_cert_path: None,
        },
        config_dir: dir.path().to_path_buf(),
        trust: vec![],
        package_path: None,
        web: None,
        storage_root: None,
        workload_config: Default::default(),
        wasi_data_dir: None,
        wasi_data_access: actr_config::WasiDataAccess::default(),
        oci: None,
        actrium: None,
    }
}

fn issuer_endpoint(server: &TestSignalingServer) -> String {
    format!("http://127.0.0.1:{}/issuer", server.port())
}

fn build_package(
    binary: &[u8],
    name: &str,
    target: &str,
    path: String,
    signing_key: &SigningKey,
    requested_fuel: Option<u64>,
    config: std::collections::BTreeMap<String, actr_pack::deployment::ConfigField>,
) -> WorkloadPackage {
    let mut manifest = actr_pack::ActrPackageManifest::from_toml(include_str!(
        "../../actr-pack/tests/fixtures/registration-v2.toml"
    ))
    .unwrap();
    manifest.actr.publisher = "test-publisher".into();
    manifest.actr.name = name.into();
    manifest.workload.profile = if target.starts_with("wasm") {
        "actr.component/1"
    } else {
        "actr.native/1"
    }
    .into();
    manifest.workload.entry = path.clone();
    manifest.workload.config = config;
    manifest.workload.wasm = requested_fuel.map(|fuel| actr_pack::WasmWorkloadDescriptor {
        fuel_per_invocation: std::num::NonZeroU64::new(fuel).unwrap(),
    });
    manifest.files[0].path = path.clone();
    if !target.starts_with("wasm") {
        manifest.files[0].media_type = "application/octet-stream".into();
    }
    WorkloadPackage::new(
        actr_pack::pack_actr_package(&actr_pack::ActrPackOptions {
            manifest,
            payloads: [(path, binary.to_vec())].into(),
            signing_key: signing_key.clone(),
        })
        .unwrap(),
    )
}

async fn assert_package_on_start_failure(
    package: WorkloadPackage,
    verifying_key: ed25519_dalek::VerifyingKey,
    actr_name: &str,
) {
    let mut server = TestSignalingServer::start()
        .await
        .expect("mock loran server should start");
    let dir = TempDir::new().unwrap();
    let hyper = Hyper::new(dev_config_with_key(&dir, &verifying_key))
        .await
        .unwrap();
    let config = test_runtime_config(&dir, &server, actr_name);
    let issuer_endpoint = issuer_endpoint(&server);

    let attached = Node::from_hyper(hyper, config)
        .attach(&package)
        .await
        .expect("package should attach");
    assert!(
        attached_node_has_hook_observer(&attached),
        "package attach should install hook observer"
    );
    let registered = attached
        .register(&issuer_endpoint)
        .await
        .expect("package should register with mock Issuer");

    let err = match registered.start().await {
        Ok(_) => panic!("start should abort when package on_start returns Err"),
        Err(err) => err,
    };
    assert!(
        err.to_string()
            .contains("fixture lifecycle on_start failed"),
        "start error should include fixture on_start failure, got: {err}"
    );

    server.shutdown().await;
}

#[cfg(all(feature = "wasm-engine", actr_wasm_fixture_available))]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn attach_wasm_package_invokes_on_start_and_aborts_on_error() {
    let signing_key = SigningKey::from_bytes(&rand::Rng::r#gen(&mut OsRng));
    let package = build_package(
        wasm_actr_fixture::WASM_ACTR_FIXTURE,
        "LifecycleWasm",
        "wasm32-wasip2",
        "bin/actr.wasm".to_string(),
        &signing_key,
        None,
        Default::default(),
    );

    assert_package_on_start_failure(package, signing_key.verifying_key(), "LifecycleWasm").await;
}

#[cfg(all(feature = "wasm-engine", actr_wasm_fixture_available))]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn signed_wasm_fuel_controls_workload_instantiation() {
    let signing_key = SigningKey::from_bytes(&rand::Rng::r#gen(&mut OsRng));
    use actr_hyper::WasmFuelPolicy::{Fixed, PackageCapped};
    use std::num::NonZeroU64;

    let mut server = TestSignalingServer::start().await.unwrap();
    let low = NonZeroU64::new(1).unwrap();
    let high = NonZeroU64::new(100_000_000).unwrap();
    for (requested_fuel, policy, succeeds) in [
        (1, None, false),
        (100_000_000, None, true),
        (100_000_000, Some(PackageCapped(low)), false),
        (100_000_000, Some(PackageCapped(high)), true),
        (100_000_000, Some(Fixed(low)), false),
        (1, Some(Fixed(high)), true),
    ] {
        let dir = TempDir::new().unwrap();
        let package = build_package(
            wasm_actr_fixture::WASM_ACTR_FIXTURE,
            "FuelWasm",
            "wasm32-wasip2",
            "bin/actr.wasm".into(),
            &signing_key,
            Some(requested_fuel),
            Default::default(),
        );
        let config =
            dev_config_with_key(&dir, &signing_key.verifying_key()).with_wasm_fuel_policy(policy);
        let hyper = Hyper::new(config).await.unwrap();
        let runtime = test_runtime_config(&dir, &server, "FuelWasm");
        let result = Node::from_hyper(hyper, runtime).attach(&package).await;
        match (succeeds, result) {
            (true, Err(error)) => panic!("requested fuel should allow instantiation: {error}"),
            (false, Ok(_)) => panic!("insufficient fuel should reject instantiation"),
            (false, Err(error)) => {
                assert!(
                    error
                        .to_string()
                        .contains("all fuel consumed by WebAssembly"),
                    "expected fuel exhaustion error, got: {error}"
                );
            }
            (true, Ok(_)) => {}
        }
    }
    server.shutdown().await;
}

#[cfg(all(feature = "wasm-engine", actr_wasm_fixture_available))]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn signed_wasm_start_fits_default_budget_but_respects_lower_ceiling() {
    use actr_hyper::WasmFuelPolicy::PackageCapped;
    use std::num::NonZeroU64;

    let signing_key = SigningKey::from_bytes(&rand::Rng::r#gen(&mut OsRng));
    let verifying_key = signing_key.verifying_key();
    let requested_fuel = NonZeroU64::new(10_000_000).unwrap();
    let package = build_package(
        wasm_actr_fixture::WASM_ACTR_FIXTURE,
        "FuelWasm",
        "wasm32-wasip2",
        "bin/actr.wasm".into(),
        &signing_key,
        Some(requested_fuel.get()),
        Default::default(),
    );
    let mut server = TestSignalingServer::start().await.unwrap();

    let lower_ceiling = NonZeroU64::new(1_000_000).unwrap();
    for (policy, succeeds) in [(None, true), (Some(PackageCapped(lower_ceiling)), false)] {
        let dir = TempDir::new().unwrap();
        let config = dev_config_with_key(&dir, &verifying_key).with_wasm_fuel_policy(policy);
        let hyper = Hyper::new(config).await.unwrap();
        let mut runtime = test_runtime_config(&dir, &server, "FuelWasm");
        runtime.realm = "fuel-budget@example.com".into();
        let attached = Node::from_hyper(hyper, runtime)
            .attach(&package)
            .await
            .expect("the same signed package should attach with either ceiling");
        let registered = attached.register(&issuer_endpoint(&server)).await.unwrap();
        let started = registered.start().await;

        match (succeeds, started) {
            (false, Err(error)) => {
                assert!(
                    error
                        .to_string()
                        .contains("WASM invocation exceeded fuel budget"),
                    "lower ceiling should fail in on_start with fuel exhaustion, got: {error}"
                );
            }
            (false, Ok(_)) => panic!("lower ceiling should exhaust fuel during on_start"),
            (true, Err(error)) => panic!("default ceiling should let on_start finish: {error}"),
            (true, Ok(reference)) => {
                reference.shutdown();
                reference.wait_for_shutdown().await;
            }
        }
    }

    server.shutdown().await;
}

#[cfg(all(feature = "wasm-engine", actr_wasm_fixture_available))]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wasm_recovery_failure_drains_replies_before_node_shutdown() {
    use actr_hyper::test_support::{signal_wasm_recovery_failure, timer_observation};

    let signing_key = SigningKey::from_bytes(&rand::Rng::r#gen(&mut OsRng));
    let package = build_package(
        wasm_actr_fixture::WASM_ACTR_FIXTURE,
        "RecoveryDrainWasm",
        "wasm32-wasip2",
        "bin/actr.wasm".into(),
        &signing_key,
        None,
        Default::default(),
    );
    let mut server = TestSignalingServer::start().await.unwrap();
    let dir = TempDir::new().unwrap();
    let hyper = Hyper::new(dev_config_with_key(&dir, &signing_key.verifying_key()))
        .await
        .unwrap();
    let mut runtime = test_runtime_config(&dir, &server, "RecoveryDrainWasm");
    runtime.realm = "fuel-budget@example.com".into();
    let reference = Node::from_hyper(hyper, runtime)
        .attach(&package)
        .await
        .unwrap()
        .register(&issuer_endpoint(&server))
        .await
        .unwrap()
        .start()
        .await
        .unwrap();

    let before = timer_observation("wasm.node.recovery_reply_drain");
    signal_wasm_recovery_failure(&reference);
    let error = tokio::time::timeout(
        std::time::Duration::from_secs(15),
        reference.wait_for_ctrl_c_and_shutdown(),
    )
    .await
    .expect("recovery failure must trigger Node shutdown")
    .unwrap_err();
    assert!(
        matches!(error, actr_protocol::ActrError::Unavailable(message) if message == "WASM guest recovery failed")
    );
    let after = timer_observation("wasm.node.recovery_reply_drain");
    assert_eq!(after.armed, before.armed + 1);
    assert_eq!(after.finished, before.finished + 1);
    assert_eq!(
        after.expired, before.expired,
        "reply pumps must drain without the 5s fallback"
    );
    server.shutdown().await;
}

#[cfg(feature = "dynclib-engine")]
fn fixture_so_path() -> PathBuf {
    actr_hyper::test_support::dynclib_fixture_path()
}

#[cfg(feature = "dynclib-engine")]
fn current_native_target() -> String {
    format!(
        "{}-unknown-{}",
        std::env::consts::ARCH,
        if std::env::consts::OS == "macos" {
            "darwin"
        } else {
            std::env::consts::OS
        }
    )
}

#[cfg(feature = "dynclib-engine")]
fn dynclib_suffix() -> &'static str {
    if cfg!(target_os = "linux") {
        ".so"
    } else if cfg!(target_os = "macos") {
        ".dylib"
    } else if cfg!(target_os = "windows") {
        ".dll"
    } else {
        ".dynlib"
    }
}

#[cfg(feature = "dynclib-engine")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn attach_dynclib_package_invokes_on_start_and_aborts_on_error() {
    let signing_key = SigningKey::from_bytes(&rand::Rng::r#gen(&mut OsRng));
    let dylib_bytes = std::fs::read(fixture_so_path()).unwrap();
    let package = build_package(
        &dylib_bytes,
        "LifecycleDynClib",
        &current_native_target(),
        format!("bin/actr{}", dynclib_suffix()),
        &signing_key,
        None,
        Default::default(),
    );

    assert_package_on_start_failure(package, signing_key.verifying_key(), "LifecycleDynClib").await;
}

#[cfg(feature = "dynclib-engine")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn signed_native_package_validates_and_delivers_instance_config() {
    use actr_pack::deployment::{ConfigField, ConfigType};
    use std::collections::BTreeMap;

    let signing_key = SigningKey::from_bytes(&rand::Rng::r#gen(&mut OsRng));
    let binary = std::fs::read(fixture_so_path()).unwrap();
    let config = BTreeMap::from([
        (
            "enabled".into(),
            ConfigField {
                kind: ConfigType::Boolean,
                required: true,
                sensitive: false,
                description: None,
            },
        ),
        (
            "max_tokens".into(),
            ConfigField {
                kind: ConfigType::Integer,
                required: true,
                sensitive: false,
                description: None,
            },
        ),
    ]);
    let name = "ConfiguredDynClib";
    let package = build_package(
        &binary,
        name,
        &current_native_target(),
        format!("bin/actr{}", dynclib_suffix()),
        &signing_key,
        None,
        config,
    );
    let mut server = TestSignalingServer::start().await.unwrap();
    let dir = TempDir::new().unwrap();
    let hyper = Hyper::new(dev_config_with_key(&dir, &signing_key.verifying_key()))
        .await
        .unwrap();

    let missing = test_runtime_config(&dir, &server, name);
    let error = Node::from_hyper(hyper, missing)
        .attach(&package)
        .await
        .err()
        .expect("missing instance configuration must reject the signed Native package");
    assert!(
        error
            .to_string()
            .contains("missing required workload field")
    );

    let dir = TempDir::new().unwrap();
    let hyper = Hyper::new(dev_config_with_key(&dir, &signing_key.verifying_key()))
        .await
        .unwrap();
    let mut configured = test_runtime_config(&dir, &server, name);
    configured.workload_config =
        actr_config::WorkloadValues(toml::from_str("enabled = false\nmax_tokens = 1024").unwrap());
    let attached = Node::from_hyper(hyper, configured)
        .attach(&package)
        .await
        .unwrap();
    let registered = attached.register(&issuer_endpoint(&server)).await.unwrap();
    let reference = registered
        .start()
        .await
        .expect("Native on_start must see the instance configuration");
    reference.shutdown();
    reference.wait_for_shutdown().await;
    server.shutdown().await;
}
