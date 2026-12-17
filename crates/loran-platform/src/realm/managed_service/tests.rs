use super::*;
use crate::{
    realm::{
        Realm,
        acl::ActrAcl,
        membership::{self, Limits},
    },
    storage::db::get_database,
    util::test_utils::utils::setup_test_db,
};
use serde_json::{Value, json};
use serial_test::serial;

const REALM: &str = "managed@acme.com";
const PRIMARY: &str = "acme.com/api@1.0.0";
const WORKER: &str = "acme.com/worker@1.0.0";
const HIDDEN: &str = "acme.com/hidden@1.0.0";
const FRONT: &str = "acme.com/ui@1.0.0";

pub(crate) fn document(realm: &str) -> Value {
    json!({
        "schema":"actr.app/v1", "sequence":1,
        "app":{"name":realm,"display_name":"Managed","application_template_id":"managed","status":"active"},
        "policy":{"membership":"invite-only"},
        "issuer":{"url":"https://acme.com/issuer","keys":[]},
        "provider":{"id":"acme.com","signaling":[],"ice":[]},
        "issued_at":"2026-12-03T00:00:00Z",
        "signature":{"key_id":"accepted-fixture","algorithm":"Ed25519","value":""},
        "primary_package":"api", "front_package":"ui",
        "packages":{
            "api":{"href":"https://acme.com/api.actr","sha256":"ab".repeat(32),"type":PRIMARY,"dependencies":{"worker":"worker"}},
            "worker":{"href":"https://acme.com/worker.actr","sha256":"bc".repeat(32),"type":WORKER,"dependencies":{"hidden":"hidden"}},
            "hidden":{"href":"https://acme.com/hidden.actr","sha256":"de".repeat(32),"type":HIDDEN},
            "ui":{"href":"https://acme.com/ui.actr","sha256":"cd".repeat(32),"type":FRONT,"dependencies":{"service":"api"}}
        }
    })
}

fn key(seed: u8) -> [u8; 32] {
    ed25519_dalek::SigningKey::from_bytes(&[seed; 32])
        .verifying_key()
        .to_bytes()
}
fn limits() -> Limits {
    Limits::from(&crate::config::RealmConfig::default())
}
async fn profile(value: &Value) {
    sqlx::query("INSERT OR REPLACE INTO realm_profile(realm,sequence,digest,document,accepted_at) VALUES (?,?, 'test',?,1)")
        .bind(value["app"]["name"].as_str().unwrap()).bind(value["sequence"].as_i64().unwrap())
        .bind(value.to_string()).execute(get_database().get_pool()).await.unwrap();
}
async fn enroll(
    reference: Option<&str>,
    seed: u8,
    actor: &str,
    digest: &str,
) -> Result<String, membership::MembershipError> {
    membership::provision_managed_service_client_for_package(
        REALM,
        membership::ManagedServicePackage {
            package_ref: reference,
            profile_sequence: 1,
            actr_type: actor,
            package_digest: digest,
            manifest_digest: &[9; 32],
        },
        &key(seed),
        limits(),
    )
    .await
}
async fn authorization(id: &str) -> Authorization {
    Authorization::load(get_database().get_pool(), REALM, id)
        .await
        .unwrap()
        .unwrap()
}

#[test]
fn standalone_service_accepts_exactly_the_signed_caller() {
    let mut profile = document(REALM);
    profile.as_object_mut().unwrap().remove("front_package");
    profile["packages"] =
        json!({"api":{"href":"https://acme.com/api.actr","sha256":"ab".repeat(32),"type":PRIMARY}});
    profile["service_caller"] = json!(WORKER);
    let mut auth = Authorization {
        package_ref: "api".into(),
        package_digest: "ab".repeat(32),
        profile_sequence: 1,
        actr_type: PRIMARY.into(),
        manifest_digest: vec![9; 32],
        actr_public_key: None,
        document: profile.to_string(),
        active: true,
    };
    assert_eq!(
        auth.allowed_sources(REALM).unwrap(),
        BTreeSet::from([WORKER.into()])
    );
    for caller in [json!("*"), json!(PRIMARY), Value::Null] {
        profile["service_caller"] = caller;
        auth.document = profile.to_string();
        assert!(auth.allowed_sources(REALM).is_err());
    }
}

#[test]
fn signed_selection_limits_service_authority_to_unambiguous_direct_edges() {
    let mut auth = Authorization {
        package_ref: "api".into(),
        package_digest: "ab".repeat(32),
        profile_sequence: 1,
        actr_type: PRIMARY.into(),
        manifest_digest: vec![9; 32],
        actr_public_key: None,
        document: document(REALM).to_string(),
        active: true,
    };
    assert_eq!(
        auth.allowed_sources(REALM).unwrap(),
        BTreeSet::from([FRONT.into(), WORKER.into()])
    );
    assert!(!auth.allowed_sources(REALM).unwrap().contains(HIDDEN));
    assert!(auth.selection("other@acme.com").is_err());
    auth.package_ref = "ui".into();
    assert!(auth.selection(REALM).is_err());
    auth.package_ref = "api".into();
    let mut changed = document(REALM);
    changed["packages"]["hidden"]["type"] = json!(WORKER);
    changed["packages"]["hidden"]["sha256"] = json!("bc".repeat(32));
    auth.document = changed.to_string();
    assert!(auth.selection(REALM).is_err());
    auth.document = document(REALM).to_string();
    auth.active = false;
    assert!(auth.selection(REALM).is_err());
}

#[tokio::test]
#[serial]
async fn slots_enroll_rotate_revoke_and_profile_changes_fail_closed() {
    setup_test_db().await.unwrap();
    Realm::create(REALM.into()).await.unwrap();
    profile(&document(REALM)).await;
    let api = enroll(None, 31, PRIMARY, &"ab".repeat(32)).await.unwrap();
    let worker = enroll(Some("worker"), 32, WORKER, &"bc".repeat(32))
        .await
        .unwrap();
    assert_eq!(
        enroll(None, 31, PRIMARY, &"ab".repeat(32)).await.unwrap(),
        api
    );
    assert!(
        enroll(None, 33, WORKER, &"bc".repeat(32)).await.is_err(),
        "legacy enrollment never guesses a non-primary slot"
    );
    assert!(
        enroll(Some("ui"), 33, FRONT, &"cd".repeat(32))
            .await
            .is_err()
    );
    assert!(
        enroll(Some("worker"), 31, WORKER, &"bc".repeat(32))
            .await
            .is_err(),
        "a client key cannot span slots"
    );
    assert!(
        enroll(Some("missing"), 33, WORKER, &"bc".repeat(32))
            .await
            .is_err()
    );
    assert!(
        enroll(Some("worker"), 33, WORKER, &"ab".repeat(32))
            .await
            .is_err()
    );

    let rotated = enroll(Some("worker"), 34, WORKER, &"bc".repeat(32))
        .await
        .unwrap();
    assert!(
        membership::client_key(REALM, &worker)
            .await
            .unwrap()
            .unwrap()
            .revoked
    );
    assert!(authorization(&api).await.selection(REALM).is_ok());
    assert!(authorization(&rotated).await.selection(REALM).is_ok());
    assert!(
        membership::revoke_managed_service_client(REALM, Some("worker"), &worker)
            .await
            .is_err(),
        "stale revoke must not affect replacement"
    );
    membership::revoke_managed_service_client(REALM, Some("worker"), &rotated)
        .await
        .unwrap();
    assert!(authorization(&rotated).await.selection(REALM).is_err());
    assert!(authorization(&api).await.selection(REALM).is_ok());
    assert!(
        enroll(Some("worker"), 34, WORKER, &"bc".repeat(32))
            .await
            .is_err(),
        "revocation is never an idempotent reactivation"
    );

    let other = "other@acme.com";
    Realm::create(other.into()).await.unwrap();
    profile(&document(other)).await;
    assert!(
        membership::provision_managed_service_client_for_package(
            other,
            membership::ManagedServicePackage {
                package_ref: Some("api"),
                profile_sequence: 1,
                actr_type: PRIMARY,
                package_digest: &"ab".repeat(32),
                manifest_digest: &[9; 32],
            },
            &key(31),
            limits()
        )
        .await
        .is_err()
    );
    // Even an old rotated-out key may not be reused by another App.
    assert!(
        membership::provision_managed_service_client_for_package(
            other,
            membership::ManagedServicePackage {
                package_ref: Some("api"),
                profile_sequence: 1,
                actr_type: PRIMARY,
                package_digest: &"ab".repeat(32),
                manifest_digest: &[9; 32],
            },
            &key(32),
            limits()
        )
        .await
        .is_err()
    );

    for mutate in ["removed", "digest", "type", "inactive", "sequence"] {
        let mut changed = document(REALM);
        changed["sequence"] = json!(2);
        match mutate {
            "removed" => {
                changed["packages"].as_object_mut().unwrap().remove("api");
            }
            "digest" => changed["packages"]["api"]["sha256"] = json!("ef".repeat(32)),
            "type" => changed["packages"]["api"]["type"] = json!("acme.com/rebound@1.0.0"),
            "inactive" => changed["app"]["status"] = json!("retired"),
            _ => changed["sequence"] = json!(0),
        }
        profile(&changed).await;
        assert!(
            authorization(&api).await.selection(REALM).is_err(),
            "{mutate}"
        );
    }
}

#[tokio::test]
#[serial]
async fn managed_acl_updates_and_reads_recheck_signed_edges() {
    setup_test_db().await.unwrap();
    Realm::create(REALM.into()).await.unwrap();
    profile(&document(REALM)).await;
    let api = enroll(None, 41, PRIMARY, &"ab".repeat(32)).await.unwrap();
    let pool = get_database().get_pool();
    let mut tx = pool.begin().await.unwrap();
    let signer = membership::check_key_on(&mut tx, REALM, &api)
        .await
        .unwrap();
    let good = || ActrAcl::new(REALM.into(), WORKER.into(), PRIMARY.into(), true);
    ActrAcl::replace_registration_policy(&mut tx, PRIMARY, &[good()], &signer)
        .await
        .unwrap();
    for rule in [
        ActrAcl::new(REALM.into(), HIDDEN.into(), PRIMARY.into(), true),
        ActrAcl::new(REALM.into(), PRIMARY.into(), WORKER.into(), true),
        ActrAcl::new_with_source_realm(REALM.into(), None, WORKER.into(), PRIMARY.into(), true),
        ActrAcl::new_with_source_realm(
            REALM.into(),
            Some("other@acme.com".into()),
            WORKER.into(),
            PRIMARY.into(),
            true,
        ),
    ] {
        assert!(
            ActrAcl::replace_registration_policy(&mut tx, &rule.to_type.clone(), &[rule], &signer)
                .await
                .is_err()
        );
    }
    tx.commit().await.unwrap();
    assert!(
        ActrAcl::can_discover(REALM, REALM, WORKER, PRIMARY)
            .await
            .unwrap()
    );
    let mut changed = document(REALM);
    changed["sequence"] = json!(2);
    changed["packages"]["api"]["dependencies"] = json!({});
    profile(&changed).await;
    assert!(
        !ActrAcl::can_discover(REALM, REALM, WORKER, PRIMARY)
            .await
            .unwrap(),
        "stored ACL must not outlive its signed edge"
    );
    profile(&document(REALM)).await;
    membership::revoke_managed_service_client(REALM, None, &api)
        .await
        .unwrap();
    assert!(
        !ActrAcl::can_discover(REALM, REALM, WORKER, PRIMARY)
            .await
            .unwrap()
    );
}
