//! Resolve a managed Service against a single read snapshot of the Issuer's
//! accepted state. The caller authenticates the Profile and deployment pins.
use actr_protocol::{
    AIdCredential, ActrId, KeyStatus, MemberRole, RegisterAuthMode,
    app_profile::AppProfile,
    prost::Message,
    realm_membership::client_key_id,
    signed_json,
    verifier::{
        ActrStateRef, canonical_actr_id, check_proof,
        compute::proofs::{Possession, VerifiedChallenge},
        evidence_digest, hash_bytes, now_ms, principal_id,
    },
};
use anyhow::{Context, Result, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use ed25519_dalek::VerifyingKey;
use platform::{aid::credential::AIdCredentialVerifier, realm::managed_service::Authorization};
use sqlx::{SqliteConnection, SqlitePool};

pub(super) struct Expected<'a> {
    /// Use AppProfile::verify and independently accepted signing keys.
    pub profile: &'a AppProfile,
    pub provider: &'a str,
    pub issuer: &'a VerifyingKey,
    /// The registered actor selected by the trusted launch and ASP placement.
    pub actor_id: &'a str,
    pub archive_sha256: [u8; 32],
    pub manifest_sha256: [u8; 32],
    /// This exception must be selected by the signed public Test policy.
    pub allow_public_development: bool,
}

pub(super) struct LiveIdentity {
    pub actor_id: String,
    pub principal_id: String,
    pub public_key: VerifyingKey,
    pub expires_at_ms: u64,
    pub development: bool,
    pub profile_sequence: u64,
    archive_sha256: [u8; 32],
    /// A verifier without stored Host evidence has no Host state revision.
    /// The caller must resolve the revision from its own authoritative ledger.
    pub current_state: Option<ActrStateRef>,
}

impl LiveIdentity {
    /// Use a freshly resolved identity at verification and recheck before
    /// publishing a result. Credential possession alone cannot grant access.
    pub fn verify_possession(
        &self,
        challenge: &VerifiedChallenge<'_>,
        signature: &[u8],
    ) -> Result<()> {
        let ctx = challenge.context();
        ensure!(
            ctx.subject.actr_id == self.actor_id
                && ctx.subject.principal_id == self.principal_id
                && ctx.profile_sequence == self.profile_sequence
                && ctx.archive_digest == self.archive_sha256
                && ctx.expires_at_ms <= self.expires_at_ms
                && self
                    .current_state
                    .as_ref()
                    .is_none_or(|state| state == &ctx.subject),
            "compute proof does not match the current managed identity"
        );
        challenge
            .verify(Possession::Actr, &self.public_key, signature, now_ms())
            .map_err(anyhow::Error::msg)
    }
}

async fn host_state(
    db: &mut SqliteConnection,
    id: &ActrId,
    principal: &str,
    archive: &[u8; 32],
) -> Result<Option<ActrStateRef>> {
    let installed: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE name='verifier_actr_state' AND type='table')",
    ).fetch_one(&mut *db).await?;
    if !installed {
        return Ok(None);
    }
    let Some(current) = super::super::state::load(db, id)
        .await
        .map_err(|_| anyhow::anyhow!("invalid verifier state record"))?
    else {
        return Ok(None);
    };
    let digest = evidence_digest(&current.evidence).map_err(anyhow::Error::msg)?;
    let state = current.evidence.state.context("missing current state")?;
    ensure!(
        state.actr_id == id.to_string_repr()
            && state.principal_id == principal
            && state.actr_state_digest.as_ref() == digest
            && current.evidence.workload.as_ref().is_some_and(
                |w| w.profile == "actr.container/1" && w.artifact_digest.as_ref() == archive
            ),
        "current Host state differs from the selected Service"
    );
    Ok(Some(state))
}

pub(super) async fn authenticate(
    pool: &SqlitePool,
    credential: &[u8],
    expected: &Expected<'_>,
) -> Result<LiveIdentity> {
    let profile = expected.profile;
    let id = canonical_actr_id(expected.actor_id).map_err(anyhow::Error::msg)?;
    ensure!(
        !expected.issuer.is_weak()
            && !profile.document().is_empty()
            && profile.app.name == id.realm
            && profile.provider.id == expected.provider
            && profile.sequence != 0
            && expected.archive_sha256 != [0; 32]
            && expected.manifest_sha256 != [0; 32]
            && (1..=actr_protocol::verifier::MAX_BODY_BYTES).contains(&credential.len()),
        "missing or mismatched identity trust inputs"
    );
    let aid = AIdCredential::decode(credential)?;
    let issuer = profile
        .issuer_key(aid.key_id)
        .context("issuer key is not listed")?;
    ensure!(
        aid.encode_to_vec() == credential
            && issuer.public_key == STANDARD.encode(expected.issuer.as_bytes())
            && issuer.status == KeyStatus::Active,
        "noncanonical credential or unapproved issuer key"
    );
    check_proof(expected.issuer, &aid.claims, &aid.signature).map_err(anyhow::Error::msg)?;
    let claims = AIdCredentialVerifier::verify(&aid, expected.issuer)?;
    let development = claims.development.unwrap_or(false);
    ensure!(
        claims.encode_to_vec() == aid.claims.as_ref()
            && claims.protocol_version == 1
            && claims.realm == id.realm
            && claims.issuer == id.realm
            && claims.provider == expected.provider
            && claims.audience == "actr.signaling"
            && claims.actr_id == expected.actor_id
            && !claims.member.is_empty()
            && claims.role == MemberRole::Viewer as i32
            && (!development || expected.allow_public_development),
        "credential does not authorize this Service identity"
    );
    let expires_at_ms = claims
        .expires_at
        .checked_mul(1000)
        .context("invalid identity expiry")?;
    let bytes: [u8; 32] = claims
        .actr_public_key
        .as_deref()
        .context("missing Actr key")?
        .try_into()?;
    let public_key = VerifyingKey::from_bytes(&bytes)?;
    ensure!(!public_key.is_weak(), "weak Actr key");

    let mut db = pool.begin().await?;
    let identity = super::super::identity(&mut db, &id)
        .await
        .map_err(|_| anyhow::anyhow!("identity lookup failed"))?
        .context("invalid or revoked Actr")?;
    ensure!(
        identity.kind == claims.actr_type
            && identity.member == claims.member
            && identity.client == claims.client_key
            && !identity.owner
            && identity.public_key.as_deref() == Some(bytes.as_slice()),
        "issued identity changed"
    );
    let auth = Authorization::load(&mut *db, &id.realm, &claims.client_key)
        .await?
        .context("managed Service authorization missing")?;
    let selection = auth.selection(&id.realm).map_err(anyhow::Error::msg)?;
    ensure!(
        signed_json::parse(auth.document.as_bytes())? == signed_json::parse(profile.document())?
            && profile.selection.as_ref() == Some(&selection)
            && selection.primary_package == auth.package_ref
            && auth.actr_type == claims.actr_type.to_string_repr()
            && auth.profile_sequence > 0
            && auth.package_digest == hex::encode(expected.archive_sha256)
            && auth.manifest_digest == expected.manifest_sha256
            && auth.actr_public_key.as_deref() == Some(bytes.as_slice()),
        "managed Service no longer matches the approved Profile or artifact"
    );

    // The local deployment may have no Publisher release. A withdrawn release
    // or a conflicting version pin can never be accepted through that path.
    let client: Vec<u8> = sqlx::query_scalar(
        "SELECT k.public_key FROM issued_actr_identity i
         JOIN managed_actr_registration a ON a.realm=i.realm AND a.serial_number=i.serial_number
            AND a.client_key_id=i.client_key_id AND a.actr_public_key=i.actr_public_key
            AND a.managed_service=1
         JOIN realm_client_key k ON k.realm=i.realm AND k.key_id=i.client_key_id
         JOIN realm_profile p ON p.realm=i.realm AND p.sequence=?3 AND p.digest=?4
         JOIN realm_issuer_key s ON s.realm=i.realm AND s.key_id=?5
            AND s.state='current' AND s.public_key=?6
         JOIN realm_package_digest d ON d.realm=i.realm AND d.actr_type=i.actr_type AND d.sha256=?7
         WHERE i.realm=?1 AND i.serial_number=?2 AND i.auth_mode=?8 AND i.development=?9
            AND NOT EXISTS (SELECT 1 FROM publisher_release r
               WHERE (r.published_sha256=?7 AND (r.status!='published' OR r.actr_type!=i.actr_type))
                  OR (r.actr_type=i.actr_type AND r.published_sha256 IS NOT NULL
                      AND r.published_sha256!=?7)
                  OR (r.status='withdrawn' AND r.candidate_sha256=?7))",
    )
    .bind(&id.realm)
    .bind(id.serial_number as i64)
    .bind(i64::try_from(profile.sequence)?)
    .bind(hex::encode(hash_bytes(auth.document.as_bytes())))
    .bind(i64::from(aid.key_id))
    .bind(&issuer.public_key)
    .bind(&auth.package_digest)
    .bind(RegisterAuthMode::Package as i32)
    .bind(development)
    .fetch_optional(&mut *db)
    .await?
    .context("missing live registration or conflicting release")?;
    let client: [u8; 32] = client
        .try_into()
        .ok()
        .context("invalid managed client key")?;
    ensure!(
        client_key_id(&client) == claims.client_key
            && !VerifyingKey::from_bytes(&client)?.is_weak(),
        "managed client key changed"
    );
    let principal_id = principal_id(&id.realm, &claims.member);
    let current_state = host_state(&mut db, &id, &principal_id, &expected.archive_sha256).await?;
    db.commit().await?;
    ensure!(now_ms() < expires_at_ms, "expired managed identity");
    Ok(LiveIdentity {
        actor_id: claims.actr_id,
        principal_id,
        public_key,
        expires_at_ms,
        development,
        profile_sequence: profile.sequence,
        archive_sha256: expected.archive_sha256,
        current_state,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use actr_protocol::{
        ActrType, DetachedSignature, IdentityClaims, RealmSigningKey, RealmSigningKeys,
        app_profile::{jcs, sign_document},
        verifier::{
            CapabilityFacts, HostFacts, LAYOUT_VERSION, SubmitActrStateEvidenceRequest,
            WorkloadFacts,
            compute::{
                context::{Context as ComputeContext, Purpose},
                proofs::{challenge_input, verify_challenge},
            },
        },
    };
    use ed25519_dalek::{Signer, SigningKey};
    use serde_json::json;

    const REALM: &str = "k7m2q9xh@demo.example";
    const ID: &str = "2af01.k7m2q9xh@demo.example";
    const TYPE: &str = "example.org/demo@0.1.0";
    const PROVIDER: &str = "provider.example";

    struct Fixture {
        profile: AppProfile,
        issuer: SigningKey,
        actor: SigningKey,
        db: SqlitePool,
        claims: IdentityClaims,
        issuer_key: VerifyingKey,
    }

    impl Fixture {
        fn expected(&self) -> Expected<'_> {
            Expected {
                profile: &self.profile,
                provider: PROVIDER,
                actor_id: ID,
                issuer: &self.issuer_key,
                archive_sha256: [6; 32],
                manifest_sha256: [7; 32],
                allow_public_development: true,
            }
        }

        fn credential(&self, claims: &IdentityClaims) -> Vec<u8> {
            let claims = claims.encode_to_vec();
            AIdCredential {
                key_id: 7,
                signature: self.issuer.sign(&claims).to_bytes().to_vec().into(),
                claims: claims.into(),
            }
            .encode_to_vec()
        }

        async fn auth(&self) -> Result<LiveIdentity> {
            authenticate(&self.db, &self.credential(&self.claims), &self.expected()).await
        }

        async fn new() -> Result<Self> {
            let signer = SigningKey::from_bytes(&[1; 32]);
            let issuer = SigningKey::from_bytes(&[2; 32]);
            let issuer_key = issuer.verifying_key();
            let actor = SigningKey::from_bytes(&[3; 32]);
            let client = SigningKey::from_bytes(&[4; 32]).verifying_key();
            let client_id = client_key_id(client.as_bytes());
            let archive = hex::encode([6; 32]);
            let published = STANDARD.encode(issuer_key.as_bytes());
            let keys = RealmSigningKeys {
                sequence: 1,
                keys: vec![RealmSigningKey {
                    id: "rs-1".into(),
                    algorithm: "Ed25519".into(),
                    public_key: STANDARD.encode(signer.verifying_key().as_bytes()),
                    status: KeyStatus::Active,
                }],
                rotations: None,
                signature: DetachedSignature {
                    key_id: "rs-1".into(),
                    algorithm: "Ed25519".into(),
                    value: STANDARD.encode([0; 64]),
                },
            };
            let mut document = json!({
                "schema":"actr.app/v1","sequence":9,
                "app":{"name":REALM,"display_name":"Demo","status":"active","application_template_id":"demo"},
                "primary_package":"service","front_package":"front",
                "packages":{
                    "service":{"type":TYPE,"href":"https://provider.example/service.actr","sha256":archive},
                    "front":{"type":"example.org/ui@0.1.0","href":"https://provider.example/ui.actr","sha256":"bb".repeat(32)}
                },
                "issuer":{"url":"https://provider.example/issuer","keys":[{"id":"7","algorithm":"Ed25519","public_key":published,"status":"active"}]},
                "provider":{"id":PROVIDER,"signaling":[],"ice":[]},
                "policy":{"membership":"invite-only"},"issued_at":"2026-01-01T00:00:00Z"
            });
            sign_document(&mut document, "rs-1", &signer);
            let doc = jcs(&document);
            let profile = AppProfile::verify(doc.as_bytes(), REALM, &keys)?;
            let claims = IdentityClaims {
                realm: REALM.into(),
                actr_id: ID.into(),
                expires_at: now_ms() / 1000 + 600,
                protocol_version: 1,
                issuer: REALM.into(),
                provider: PROVIDER.into(),
                audience: "actr.signaling".into(),
                actr_type: ActrType::from_string_repr(TYPE)?,
                member: "member".into(),
                client_key: client_id.clone(),
                role: MemberRole::Viewer as i32,
                development: Some(true),
                actr_public_key: Some(actor.verifying_key().to_bytes().to_vec().into()),
            };
            let db = sqlx::sqlite::SqlitePoolOptions::new()
                .max_connections(1)
                .connect("sqlite::memory:")
                .await?;
            sqlx::raw_sql(
                "CREATE TABLE realm(name TEXT,enabled INTEGER,status TEXT,expires_at INTEGER);
                 CREATE TABLE realm_member(realm TEXT, member_id TEXT, status TEXT, role TEXT);
                 CREATE TABLE realm_client_key(realm TEXT,member_id TEXT,key_id TEXT,public_key BLOB,revoked_at INTEGER);
                 CREATE TABLE issued_actr_identity(realm TEXT,serial_number INTEGER,actr_type TEXT,member_id TEXT,
                  client_key_id TEXT,actr_public_key BLOB,auth_mode INTEGER,development INTEGER);
                 CREATE TABLE realm_profile(realm TEXT,sequence INTEGER,digest TEXT,document TEXT);
                 CREATE TABLE realm_issuer_key(realm TEXT,key_id INTEGER,public_key TEXT,state TEXT);
                 CREATE TABLE managed_service_client(realm TEXT,client_key_id TEXT,profile_sequence INTEGER,
                  actr_type TEXT,manifest_digest BLOB,actr_public_key BLOB,package_ref TEXT,package_digest TEXT);
                 CREATE TABLE managed_actr_registration(realm TEXT,client_key_id TEXT,actr_public_key BLOB,
                  serial_number INTEGER,managed_service INTEGER);
                 CREATE TABLE realm_package_digest(realm TEXT,actr_type TEXT,sha256 TEXT);
                 CREATE TABLE revoked_actr(realm TEXT,serial_number INTEGER);
                 CREATE TABLE publisher_release(actr_type TEXT,candidate_sha256 TEXT,published_sha256 TEXT,status TEXT);"
            ).execute(&db).await?;
            let serial = canonical_actr_id(ID).unwrap().serial_number as i64;
            sqlx::query("INSERT INTO realm VALUES (?,1,'active',NULL)")
                .bind(REALM)
                .execute(&db)
                .await?;
            sqlx::query("INSERT INTO realm_member VALUES (?,'member','active','viewer')")
                .bind(REALM)
                .execute(&db)
                .await?;
            sqlx::query("INSERT INTO realm_client_key VALUES (?,'member',?,?,NULL)")
                .bind(REALM)
                .bind(&client_id)
                .bind(client.to_bytes().to_vec())
                .execute(&db)
                .await?;
            let pk = actor.verifying_key().to_bytes().to_vec();
            sqlx::query("INSERT INTO issued_actr_identity VALUES (?,?,?,'member',?,?,1,1)")
                .bind(REALM)
                .bind(serial)
                .bind(TYPE)
                .bind(&client_id)
                .bind(&pk)
                .execute(&db)
                .await?;
            sqlx::query("INSERT INTO realm_profile VALUES (?,9,?,?)")
                .bind(REALM)
                .bind(hex::encode(hash_bytes(doc.as_bytes())))
                .bind(&doc)
                .execute(&db)
                .await?;
            sqlx::query("INSERT INTO realm_issuer_key VALUES (?,7,?,'current')")
                .bind(REALM)
                .bind(published)
                .execute(&db)
                .await?;
            sqlx::query("INSERT INTO managed_service_client VALUES (?,?,9,?,?,?,'service',?)")
                .bind(REALM)
                .bind(&client_id)
                .bind(TYPE)
                .bind(vec![7u8; 32])
                .bind(&pk)
                .bind(&archive)
                .execute(&db)
                .await?;
            sqlx::query("INSERT INTO managed_actr_registration VALUES (?,?,?,?,1)")
                .bind(REALM)
                .bind(&client_id)
                .bind(pk)
                .bind(serial)
                .execute(&db)
                .await?;
            sqlx::query("INSERT INTO realm_package_digest VALUES (?,?,?)")
                .bind(REALM)
                .bind(TYPE)
                .bind(archive)
                .execute(&db)
                .await?;
            Ok(Self {
                profile,
                issuer,
                actor,
                db,
                claims,
                issuer_key,
            })
        }
    }

    #[tokio::test]
    async fn signed_managed_actor_requires_live_scope_and_current_key_possession() -> Result<()> {
        let f = Fixture::new().await?;
        let live = f.auth().await?;
        assert!(live.development && live.current_state.is_none());
        assert_eq!(live.public_key, f.actor.verifying_key());
        let now = now_ms();
        let ctx = ComputeContext {
            challenge_id: [8; 16],
            nonce: [9; 32],
            realm: REALM.into(),
            subject: ActrStateRef {
                actr_id: ID.into(),
                principal_id: principal_id(REALM, "member"),
                revision: 1,
                actr_state_digest: vec![12; 32].into(),
            },
            actr_key_digest: hash_bytes(live.public_key.as_bytes()),
            instance_id: uuid::Uuid::new_v4(),
            service_id: uuid::Uuid::new_v4(),
            deployment_revision: 6,
            lease_generation: 3,
            profile_sequence: 9,
            policy_digest: [13; 32],
            deployment_digest: [14; 32],
            reference_digest: [15; 32],
            launch_digest: [16; 32],
            audience: "public".into(),
            purpose: Purpose::RuntimeAdmission,
            model_digest: [17; 32],
            archive_digest: [6; 32],
            recipient_key_digest: [18; 32],
            channel_digest: [19; 32],
            expires_at_ms: now + 30000,
        };
        let verifier = SigningKey::from_bytes(&[21; 32]);
        let input = challenge_input(&ctx, now).unwrap();
        let wire = jcs(&json!(ctx.fields().unwrap()));
        let challenge = verify_challenge(
            &ctx,
            wire.as_bytes(),
            &verifier.verifying_key(),
            &verifier.sign(&input).to_bytes(),
            now,
        )
        .unwrap();
        let sig = challenge.sign(Possession::Actr, &f.actor, now).unwrap();
        live.verify_possession(&challenge, &sig)?;
        assert!(live.verify_possession(&challenge, &[0; 64]).is_err());
        let mut other = f.auth().await?;
        other.profile_sequence += 1;
        assert!(other.verify_possession(&challenge, &sig).is_err());
        other.profile_sequence = live.profile_sequence;
        other.archive_sha256 = [44; 32];
        assert!(other.verify_possession(&challenge, &sig).is_err());
        Ok(())
    }

    #[tokio::test]
    async fn rejects_forged_stale_or_misdirected_credentials() -> Result<()> {
        let f = Fixture::new().await?;
        let mut bytes = f.credential(&f.claims);
        let mut expect = f.expected();
        expect.allow_public_development = false;
        assert!(authenticate(&f.db, &bytes, &expect).await.is_err());
        expect = f.expected();
        expect.archive_sha256 = [44; 32];
        assert!(authenticate(&f.db, &bytes, &expect).await.is_err());
        expect = f.expected();
        expect.manifest_sha256 = [44; 32];
        assert!(authenticate(&f.db, &bytes, &expect).await.is_err());
        expect = f.expected();
        let other_key = f.actor.verifying_key();
        expect.issuer = &other_key;
        assert!(authenticate(&f.db, &bytes, &expect).await.is_err());
        bytes[20] ^= 1;
        assert!(authenticate(&f.db, &bytes, &f.expected()).await.is_err());
        for edit in [
            (|c: &mut IdentityClaims| c.audience = "other".into()) as fn(&mut IdentityClaims),
            |c| c.provider = "other.example".into(),
            |c| c.realm = "other@demo.example".into(),
            |c| c.issuer = "other@demo.example".into(),
            |c| c.actr_id = "3af01.k7m2q9xh@demo.example".into(),
            |c| c.actr_type.name = "other".into(),
            |c| c.client_key = "unknown".into(),
            |c| c.role = MemberRole::Owner as i32,
            |c| c.member = "someone".into(),
            |c| c.development = None,
            |c| c.expires_at = 1,
            |c| c.actr_public_key = Some(vec![0; 32].into()),
        ] {
            let mut c = f.claims.clone();
            edit(&mut c);
            assert!(
                authenticate(&f.db, &f.credential(&c), &f.expected())
                    .await
                    .is_err()
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn changes_to_the_live_registration_fence_the_credential() -> Result<()> {
        for mutation in [
            "UPDATE realm SET enabled=0",
            "UPDATE realm SET expires_at=1",
            "UPDATE realm_member SET status='removed'",
            "UPDATE realm_member SET role='editor'",
            "UPDATE realm_client_key SET revoked_at=1",
            "UPDATE realm_client_key SET public_key=zeroblob(32)",
            "UPDATE issued_actr_identity SET auth_mode=2",
            "UPDATE issued_actr_identity SET development=0",
            "UPDATE issued_actr_identity SET actr_public_key=zeroblob(32)",
            "INSERT INTO revoked_actr SELECT realm,serial_number FROM issued_actr_identity",
            "UPDATE realm_profile SET sequence=10",
            "UPDATE realm_profile SET document='{}'",
            "UPDATE realm_profile SET digest='invalid'",
            "UPDATE realm_issuer_key SET state='next'",
            "UPDATE managed_service_client SET manifest_digest=zeroblob(32)",
            "UPDATE managed_service_client SET package_ref='front'",
            "UPDATE managed_service_client SET actr_public_key=zeroblob(32)",
            "UPDATE managed_service_client SET profile_sequence=10",
            "UPDATE managed_actr_registration SET managed_service=0",
            "UPDATE realm_package_digest SET sha256='wrong'",
            "INSERT INTO publisher_release SELECT actr_type,'candidate',sha256,'withdrawn' FROM realm_package_digest",
            "INSERT INTO publisher_release SELECT actr_type,'candidate','other','published' FROM realm_package_digest",
        ] {
            let f = Fixture::new().await?;
            f.auth().await?;
            sqlx::query(mutation).execute(&f.db).await?;
            assert!(f.auth().await.is_err(), "accepted {mutation}");
        }
        Ok(())
    }

    #[tokio::test]
    async fn rechecks_stored_host_state_digest_and_artifact() -> Result<()> {
        let f = Fixture::new().await?;
        sqlx::query("CREATE TABLE verifier_actr_state(realm TEXT, serial_number INTEGER,evidence BLOB,config_digest BLOB,assurance BLOB)")
            .execute(&f.db).await?;
        assert!(f.auth().await?.current_state.is_none());
        let mut evidence = SubmitActrStateEvidenceRequest {
            state: Some(ActrStateRef {
                actr_id: ID.into(),
                principal_id: principal_id(REALM, "member"),
                revision: 17,
                actr_state_digest: Default::default(),
            }),
            policy_digest: vec![11; 32].into(),
            layout_version: LAYOUT_VERSION,
            workload: Some(WorkloadFacts {
                profile: "actr.container/1".into(),
                version: Some("0.1.0".into()),
                artifact_digest: vec![6; 32].into(),
                ..Default::default()
            }),
            capabilities: Some(CapabilityFacts::default()),
            host: Some(HostFacts {
                isolation_profile: "test".into(),
                ..Default::default()
            }),
        };
        for i in 0..3 {
            if i == 1 {
                evidence.state.as_mut().unwrap().revision = 18;
            }
            if i == 2 {
                evidence.workload.as_mut().unwrap().artifact_digest = vec![2; 32].into();
            }
            if i != 1 {
                let digest = evidence_digest(&evidence).unwrap();
                evidence.state.as_mut().unwrap().actr_state_digest = digest.to_vec().into();
            }
            sqlx::query("DELETE FROM verifier_actr_state")
                .execute(&f.db)
                .await?;
            sqlx::query("INSERT INTO verifier_actr_state SELECT realm,serial_number,?,zeroblob(32),NULL FROM issued_actr_identity")
                .bind(evidence.encode_to_vec()).execute(&f.db).await?;
            if i == 0 {
                assert_eq!(f.auth().await?.current_state, evidence.state);
            } else {
                assert!(f.auth().await.is_err());
            }
        }
        Ok(())
    }
}
