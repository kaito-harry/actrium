use std::{path::Path, time::Duration};

use actr_protocol::{
    app_profile::{AppProfile, AppStatus, MembershipMode},
    authority::RealmSigningKeys,
    realm_membership::RealmClientKeyFile,
};
use anyhow::{Context, Result, ensure};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use reqwest::{Client, Response, StatusCode, Url};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use asp_protocol::artifact::validate_digest;

use crate::{
    catalog::{Catalog, verify_front_selection},
    protocol::{Artifact, Deployment, Package, PublishedRelease, StartPublished},
    store::{Service, Store},
};

pub struct Loran {
    client: Client,
    admin: Url,
    password: String,
    realm_signers: RealmSigningKeys,
    provider: String,
    asp_url: Url,
}

impl Loran {
    pub fn new(
        admin: Url,
        password: String,
        publisher_ca: Option<&Path>,
        realm_signers: RealmSigningKeys,
        provider: String,
        asp_url: Url,
    ) -> Result<Self> {
        ensure!(
            admin.scheme() == "https" && asp_url.scheme() == "https",
            "Loran and ASP URLs must use HTTPS"
        );
        let mut client = Client::builder()
            .use_rustls_tls()
            .timeout(Duration::from_secs(15))
            .redirect(reqwest::redirect::Policy::none());
        if let Some(path) = publisher_ca {
            for cert in reqwest::Certificate::from_pem_bundle(&std::fs::read(path)?)? {
                client = client.add_root_certificate(cert);
            }
        }
        Ok(Self {
            client: client.build()?,
            admin,
            password,
            realm_signers,
            provider,
            asp_url,
        })
    }

    fn admin_url(&self, segments: &[&str]) -> Result<Url> {
        let mut url = self.admin.clone();
        url.path_segments_mut()
            .map_err(|_| anyhow::anyhow!("invalid Loran admin URL"))?
            .clear()
            .extend(["admin", "api"])
            .extend(segments.iter().copied());
        Ok(url)
    }

    async fn token(&self) -> Result<String> {
        let response = self
            .client
            .post(self.admin_url(&["auth", "login"])?)
            .json(&json!({"password":self.password}))
            .send()
            .await?
            .error_for_status()?;
        let body: Value = response.json().await?;
        Ok(body["token"]
            .as_str()
            .context("Loran login response has no token")?
            .to_owned())
    }

    fn package(&self, artifact: &Artifact) -> Result<Value> {
        Ok(json!({
            "type": artifact.actor_type,
            "sha256": artifact.sha256,
            "href": self.asp_url.join(&format!("packages/{}.actr", artifact.sha256))?,
        }))
    }

    pub async fn prepare_published(
        &self,
        input: &StartPublished,
        catalog: &Catalog,
    ) -> Result<Package> {
        self.prepare_package(&input.service_digest, Some(&input.front_digest), catalog)
            .await
    }

    pub async fn prepare_package(
        &self,
        service_digest: &str,
        front_digest: Option<&str>,
        catalog: &Catalog,
    ) -> Result<Package> {
        validate_digest(service_digest)?;
        let token = self.token().await?;
        let service = self.published_release(&token, service_digest).await?;
        ensure!(
            matches!(
                service.profile.as_str(),
                "actr.component/1" | "actr.container/1" | "actr.native/1"
            ),
            "selected release is not a supported Service"
        );
        let profile = service.profile.clone();
        let service = self.cache_published(service, catalog).await?;
        let front = if let Some(digest) = front_digest {
            validate_digest(digest)?;
            let release = self.published_release(&token, digest).await?;
            ensure!(
                release.profile == "keel.guest/1",
                "selected release is not a Front"
            );
            let artifact = self.cache_published(release, catalog).await?;
            let path = catalog.path(&artifact.sha256)?;
            let verify = service.clone();
            tokio::task::spawn_blocking(move || verify_front_selection(&path, &verify)).await??;
            Some(artifact)
        } else {
            None
        };
        Ok(Package {
            name: service.actor_type.clone(),
            profile,
            service,
            front,
            publisher_id: None,
        })
    }

    async fn published_release(&self, token: &str, digest: &str) -> Result<PublishedRelease> {
        let release = self
            .client
            .get(self.admin_url(&["services", "asp", "published", digest])?)
            .bearer_auth(token)
            .send()
            .await?
            .error_for_status()?
            .json::<PublishedRelease>()
            .await?;
        ensure!(
            release.artifact.sha256 == digest,
            "Loran returned a different release digest"
        );
        Ok(release)
    }

    async fn cache_published(
        &self,
        release: PublishedRelease,
        catalog: &Catalog,
    ) -> Result<Artifact> {
        let download = self
            .client
            .get(self.admin.join("/actr/packages/artifact")?)
            .query(&[("sha256", release.artifact.sha256.as_str())])
            .timeout(Duration::from_secs(6 * 60 * 60));
        catalog.cache_release(release, download).await
    }

    pub async fn provision(
        &self,
        service: &Service,
        open: bool,
        store: &Store,
        catalog: &Catalog,
        dependencies: std::collections::BTreeMap<
            String,
            actr_protocol::managed_egress::ManagedActrBinding,
        >,
        public_https: std::collections::BTreeMap<String, String>,
    ) -> Result<(Deployment, Option<RealmClientKeyFile>)> {
        let realm = service.realm.as_deref().context("missing intended Realm")?;
        let token = self.token().await?;
        let membership = if open {
            MembershipMode::Open
        } else {
            MembershipMode::InviteOnly
        };
        let signed = service
            .application
            .as_ref()
            .and_then(|app| app.signed_profile.as_ref());
        let local = store.local_selection(service, &self.provider)?;
        if local.is_some() {
            ensure!(
                !open && service.package.front.is_none() && service.application.is_none(),
                "invalid pool-local selection"
            );
        }
        let (profile, signed_profile) = if let Some(document) = signed {
            (self.verify_profile(document, realm)?, document.clone())
        } else {
            let service_package = self.package(&service.package.service)?;
            let mut selection =
                json!({"primary_package":"echo","packages":{"echo":service_package}});
            let mut template = Sha256::new();
            template.update(service.package.service.sha256.as_bytes());
            if let Some(approval) = &local {
                selection["service_caller"] = json!(approval.caller);
                template.update(approval.caller.as_bytes());
            } else {
                let artifact = service
                    .package
                    .front
                    .as_ref()
                    .context("missing paired package")?;
                let mut front = self.package(artifact)?;
                front["dependencies"] = json!({"service":"echo"});
                selection["front_package"] = json!("front");
                selection["packages"]["front"] = front;
                template.update(artifact.sha256.as_bytes());
            }
            match self.profile(realm, &token).await? {
                Some(profile) => profile,
                None => {
                    let template_id = format!("asp-{}", hex::encode(&template.finalize()[..20]));
                    selection["app_id"] = json!(realm);
                    selection["display_name"] = json!(service.name);
                    selection["policy"] = json!({"membership":membership.as_str()});
                    selection["application_template_id"] = json!(template_id);
                    let response = self
                        .client
                        .post(self.admin_url(&["apps"])?)
                        .bearer_auth(&token)
                        .json(&selection)
                        .send()
                        .await?;
                    let created = require_success(response, "create Realm").await?;
                    if !open {
                        if let Some(invite) = created["owner_invite"].as_str() {
                            store.record_owner_invite(service.id, invite)?;
                        }
                    }
                    self.profile(realm, &token)
                        .await?
                        .context("Loran has not published the Realm Profile")?
                }
            }
        };
        ensure!(
            profile.app.status == AppStatus::Active && profile.policy.membership == membership,
            "Realm is not active with the selected admission policy"
        );
        ensure!(
            profile.provider.id == self.provider,
            "Realm Profile points to the wrong AFP"
        );
        let selection = profile
            .selection
            .as_ref()
            .context("Realm Profile has no package selection")?;
        if let Some(approval) = &local {
            ensure!(
                selection.service_caller.as_ref() == Some(&approval.caller),
                "different caller ACL in Realm"
            );
            selection.primary_service().map_err(anyhow::Error::msg)?;
        }
        let (package_ref, package) = selection
            .packages
            .iter()
            .filter(|(reference, _)| **reference != selection.front_package)
            .find(|(_, package)| {
                package.fixed_digest() == Some(service.package.service.sha256.as_str())
                    && package.r#type == service.package.service.actor_type
            })
            .context("Realm does not select the deployed Service package")?;
        if signed.is_none() {
            ensure!(
                package.href
                    == self.package(&service.package.service)?["href"]
                        .as_str()
                        .context("missing Service URL")?,
                "Realm selected a different package origin"
            );
        }
        let realm_client = if open
            || service
                .application
                .as_ref()
                .is_some_and(|app| app.agent_redeems_invite)
        {
            None
        } else {
            if store.owner_invite(service.id)?.is_none() {
                let members = self
                    .client
                    .get(self.admin_url(&["apps", realm, "members"])?)
                    .bearer_auth(&token)
                    .send()
                    .await?;
                let members = require_success(members, "read Realm members").await?;
                let members = members["members"]
                    .as_array()
                    .context("Loran did not return Realm members")?;
                if !members
                    .iter()
                    .any(|member| member["role"] == "owner" && member["status"] == "active")
                {
                    let invite = self
                        .client
                        .post(self.admin_url(&["apps", realm, "owner-invite"])?)
                        .bearer_auth(&token)
                        .send()
                        .await?;
                    let invite =
                        require_success(invite, "recover initial Owner invitation").await?;
                    store.record_owner_invite(
                        service.id,
                        invite["owner_invite"]
                            .as_str()
                            .context("Loran did not return an Owner invitation")?,
                    )?;
                }
            }
            let key = store.service_key(service.id)?;
            let manifest_digest = if let Some(approval) = local {
                approval.manifest
            } else {
                let package_path = catalog.path(&service.package.service.sha256)?;
                let package_profile = service.package.profile.clone();
                tokio::task::spawn_blocking(move || {
                    crate::catalog::service_manifest_digest_from_path(
                        &package_path,
                        &package_profile,
                    )
                })
                .await
                .context("manifest digest task failed")??
            };
            let response = self
                .client
                .post(self.admin_url(&["apps", realm, "managed-service-client"])?)
                .bearer_auth(&token)
                .json(&json!({
                    "package_ref": package_ref,
                    "profile_sequence": profile.sequence,
                    "actor_type": package.r#type, "package_digest": package.sha256,
                    "manifest_digest": STANDARD.encode(manifest_digest),
                    "public_key": STANDARD.encode(key.verifying_key().to_bytes()),
                }))
                .send()
                .await?;
            let reply = require_success(response, "enroll managed Service client").await?;
            let file = RealmClientKeyFile::new(realm, &self.provider, &profile.issuer.url, &key);
            ensure!(
                reply["key_id"] == file.key_id,
                "Loran returned a different managed client key"
            );
            Some(file)
        };
        let signaling = profile
            .provider
            .signaling
            .into_iter()
            .min_by_key(|endpoint| endpoint.priority)
            .context("Realm Profile has no signaling endpoint")?;
        let resources = service.prepared_resources();
        Ok((
            Deployment {
                package: service.package.clone(),
                realm: realm.into(),
                issuer: profile.issuer.url,
                signaling: signaling.url,
                ice_urls: profile
                    .provider
                    .ice
                    .into_iter()
                    .flat_map(|endpoint| endpoint.urls)
                    .collect(),
                service_href: package.href.clone(),
                dependencies,
                public_https,
                http_terminals: Default::default(),
                workload_config: Default::default(),
                generate_peer_acl: service
                    .application
                    .as_ref()
                    .is_none_or(|app| app.generate_peer_acl),
                open_join: open,
                profile_sequence: profile.sequence,
                realm_profile: Some(signed_profile),
                cpu_millis: resources.cpu_millis,
                memory_bytes: resources.memory_bytes,
                storage_bytes: resources.storage_bytes,
            },
            realm_client,
        ))
    }

    async fn profile(&self, realm: &str, token: &str) -> Result<Option<(AppProfile, String)>> {
        let response = self
            .client
            .get(self.admin_url(&["apps", realm, "profile"])?)
            .query(&[("optional", "true")])
            .bearer_auth(token)
            .send()
            .await?
            .error_for_status()?;
        let body: Value = response.json().await?;
        let Some(profile) = body.get("profile").filter(|profile| !profile.is_null()) else {
            return Ok(None);
        };
        let document = serde_json::to_string(profile)?;
        Ok(Some((self.verify_profile(&document, realm)?, document)))
    }

    pub(crate) fn verify_profile(&self, document: &str, realm: &str) -> Result<AppProfile> {
        let profile = AppProfile::verify(document.as_bytes(), realm, &self.realm_signers)?;
        ensure!(
            profile.provider.id == self.provider,
            "Realm Profile points to the wrong AFP"
        );
        Ok(profile)
    }

    pub async fn retire(&self, realm: &str) -> Result<()> {
        let token = self.token().await?;
        if self
            .profile(realm, &token)
            .await?
            .is_some_and(|(profile, _)| profile.app.status == AppStatus::Retired)
        {
            return Ok(());
        }
        let response = self
            .client
            .post(self.admin_url(&["apps", realm, "retire"])?)
            .bearer_auth(&token)
            .send()
            .await?;
        if response.status() == StatusCode::NOT_FOUND {
            return Ok(());
        }
        require_success(response, "retire Realm").await.map(drop)
    }
}

async fn require_success(response: Response, operation: &str) -> Result<Value> {
    let status = response.status();
    ensure!(
        status.is_success() && status != StatusCode::NO_CONTENT,
        "Loran {operation} returned {status}"
    );
    let body: Value = response.json().await?;
    ensure!(
        body["success"].as_bool() == Some(true),
        "Loran refused to {operation}"
    );
    Ok(body)
}

#[cfg(test)]
mod tests {
    use super::*;
    use actr_protocol::authority::{DetachedSignature, KeyStatus, RealmSigningKey};
    use axum::{
        Json, Router,
        extract::Path as RoutePath,
        routing::{get, post},
    };
    use ed25519_dalek::SigningKey;
    use std::{
        collections::{BTreeMap, HashMap},
        sync::{Arc, Mutex},
    };

    use crate::protocol::{Backend, Capacity};

    async fn standalone_profile_requests_peer_acl(published: bool) -> Result<()> {
        let directory = tempfile::tempdir()?;
        let store = Store::open(&directory.path().join("asp.db"))?;
        let capacity = Capacity {
            backend: Backend::Vm,
            architecture: "x86_64".into(),
            cpu_millis: 8_000,
            memory_bytes: 16 * 1024 * 1024 * 1024,
            storage_bytes: 8 * 1024 * 1024 * 1024,
            profiles: vec!["actr.component/1".into()],
            storage_class: None,
            kubernetes: None,
        };
        store.invite("test pool", "invitation")?;
        let pool = store
            .enroll("invitation", "csr", &capacity, None, |_| {
                Ok(("certificate".into(), "fingerprint".into()))
            })?
            .pool_id;
        store.enable_pool(pool, true)?;
        store.poll(pool, "fingerprint", &capacity, &[], &[], true)?;

        let package = Package {
            name: "Echo".into(),
            profile: "actr.component/1".into(),
            service: Artifact {
                sha256: "a".repeat(64),
                actor_type: "publisher.example/echo@1.0.0".into(),
                public_key: STANDARD.encode([2u8; 32]),
                key_id: "test-key".into(),
            },
            front: Some(Artifact {
                sha256: "b".repeat(64),
                actor_type: "publisher.example/front@1.0.0".into(),
                public_key: STANDARD.encode([2u8; 32]),
                key_id: "test-key".into(),
            }),
            publisher_id: None,
        };
        let service = if published {
            let input = StartPublished {
                request_id: uuid::Uuid::new_v4(),
                name: "published echo".into(),
                pool_id: pool,
                service_digest: package.service.sha256.clone(),
                front_digest: package.front.as_ref().unwrap().sha256.clone(),
                open: true,
            };
            let operation = store.deploy_published(
                package.clone(),
                &input,
                "published",
                "fp",
                "afp.example",
            )?;
            store.service(operation.service_id)?
        } else {
            let prepared = store.prepare(
                package.clone(),
                "reserved echo".into(),
                pool,
                crate::protocol::Resources::for_profile(&package.profile),
                "prepare",
                "fp",
            )?;
            let reserved = store.reserve(prepared.id, pool)?;
            let operation = store.initialize(
                prepared.id,
                reserved.lease_id.unwrap(),
                "initialize",
                "afp.example",
                true,
            )?;
            store.service(operation.service_id)?
        };
        assert!(service.application.is_none());
        let realm = service.realm.clone().unwrap();
        let key = SigningKey::from_bytes(&[7; 32]);
        let signers = RealmSigningKeys {
            sequence: 1,
            keys: vec![RealmSigningKey {
                id: "rs-1".into(),
                algorithm: "Ed25519".into(),
                public_key: STANDARD.encode(key.verifying_key().to_bytes()),
                status: KeyStatus::Active,
            }],
            rotations: None,
            signature: DetachedSignature {
                key_id: "rs-1".into(),
                algorithm: "Ed25519".into(),
                value: STANDARD.encode([0u8; 64]),
            },
        };
        let mut profile = json!({
            "schema":"actr.app/v1", "sequence":1,
            "app":{"name":realm,"display_name":"Echo","status":"active","application_template_id":"test"},
            "primary_package":"echo", "front_package":"front",
            "packages":{
                "echo":{"type":package.service.actor_type,"sha256":package.service.sha256,
                    "href":format!("https://asp.example/packages/{}.actr", package.service.sha256)},
                "front":{"type":package.front.as_ref().unwrap().actor_type,
                    "sha256":package.front.as_ref().unwrap().sha256,
                    "href":format!("https://asp.example/packages/{}.actr", package.front.as_ref().unwrap().sha256),
                    "dependencies":{"service":"echo"}}
            },
            "issuer":{"url":"https://afp.example/issuer","keys":[{"id":"7","algorithm":"Ed25519","public_key":STANDARD.encode([1u8;32]),"status":"active"}]},
            "provider":{"id":"afp.example","signaling":[{"url":"wss://afp.example/signaling","priority":1,"control_plane_id":"afp.example/v1","ticket_audience":"signal"}],"ice":[{"urls":["stun:afp.example:3478"]}]},
            "policy":{"membership":"open"}, "issued_at":"2020-01-01T00:00:00Z"
        });
        actr_protocol::app_profile::sign_document(&mut profile, "rs-1", &key);
        let profiles = Arc::new(Mutex::new(HashMap::from([(realm.clone(), profile)])));
        let app = Router::new()
            .route(
                "/admin/api/auth/login",
                post(|| async { Json(json!({"token":"test"})) }),
            )
            .route(
                "/admin/api/apps/{realm}/profile",
                get(move |RoutePath(realm): RoutePath<String>| {
                    let profiles = profiles.clone();
                    async move { Json(json!({"profile":profiles.lock().unwrap().get(&realm)})) }
                }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let admin = format!("http://{}/", listener.local_addr()?).parse()?;
        let task = tokio::spawn(async move { axum::serve(listener, app).await });
        let loran = Loran {
            client: Client::new(),
            admin,
            password: "test".into(),
            realm_signers: signers,
            provider: "afp.example".into(),
            asp_url: "https://asp.example/".parse()?,
        };
        let (deployment, _) = loran
            .provision(
                &service,
                true,
                &store,
                &Catalog::default(),
                BTreeMap::new(),
                BTreeMap::new(),
            )
            .await?;
        task.abort();
        assert!(deployment.realm_profile.is_some());
        assert!(
            deployment.generate_peer_acl,
            "standalone Service needs profile-derived peer ACLs"
        );
        Ok(())
    }

    #[tokio::test]
    async fn standalone_initialize_requests_profile_derived_peer_acl() -> Result<()> {
        standalone_profile_requests_peer_acl(false).await
    }

    #[tokio::test]
    async fn standalone_published_deploy_requests_profile_derived_peer_acl() -> Result<()> {
        standalone_profile_requests_peer_acl(true).await
    }
}
