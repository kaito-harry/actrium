//! Verify both the operator's signed snapshot and the current published
//! document with the domain's live HTTPS authority descriptor.
use actr_protocol::{
    AuthorityDescriptor, KeyPinOutcome, RealmSigningKeys,
    app_profile::{AppProfile, MAX_APP_PROFILE_BYTES, app_profile_urls, jcs},
    signed_json,
    uri::{ActrUri, parse_realm_name},
};
use anyhow::{Context, Result, bail, ensure};
use reqwest::{Client, Url};
use std::time::Duration;

pub(super) fn endpoint(raw: &str, scheme: &str, domain: &str) -> Result<Url> {
    let url = Url::parse(raw)?;
    ensure!(
        url.scheme() == scheme
            && url.host_str() == Some(domain)
            && url.port().is_none()
            && url.username().is_empty()
            && url.password().is_none()
            && url.query().is_none()
            && url.fragment().is_none()
            && url.as_str() == raw,
        "endpoint outside approved origin"
    );
    Ok(url)
}

async fn fetch(client: &Client, url: Url) -> Result<Vec<u8>> {
    let mut response = client
        .get(url)
        .header(reqwest::header::ACCEPT, "application/json")
        .send()
        .await?;
    ensure!(
        response.status().is_success()
            && response
                .content_length()
                .is_none_or(|size| size <= MAX_APP_PROFILE_BYTES as u64),
        "unexpected document"
    );
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        ensure!(
            chunk.len() <= MAX_APP_PROFILE_BYTES - body.len(),
            "oversize document"
        );
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

/// Revalidate a trusted signed profile against the current authority descriptor.
/// All requests stay on the pre-approved TLS origin and are bounded.
pub async fn verified_profile(realm: &str, domain: &str, pin: &[u8]) -> Result<AppProfile> {
    let uri = parse_realm_name(realm)?;
    ensure!(
        !uri.is_local() && uri.domain() == domain,
        "incorrect Realm authority"
    );
    let discovery = endpoint(
        &uri.discovery_url().context("missing authority URL")?,
        "https",
        domain,
    )?;
    let client = Client::builder()
        .https_only(true)
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(8))
        .timeout(Duration::from_secs(16))
        .build()?;
    let doc = signed_json::parse(&fetch(&client, discovery).await?)?;
    let descriptor: AuthorityDescriptor = serde_json::from_value(doc.clone())?;
    descriptor.validate_for(&ActrUri::from_domain(domain)?)?;
    let (keys, accepted) = RealmSigningKeys::accept(&doc["app_signing_keys"], None)?;
    ensure!(
        matches!(accepted, KeyPinOutcome::Accepted(_)),
        "unaccepted signer"
    );
    let pinned = AppProfile::verify(pin, realm, &keys)?;
    let canonical = jcs(&signed_json::parse(pin)?);
    for candidate in app_profile_urls(&descriptor, realm)? {
        let Ok(url) = endpoint(&candidate, "https", domain) else {
            continue;
        };
        let Ok(raw) = fetch(&client, url).await else {
            continue;
        };
        let Ok(current) = AppProfile::verify(&raw, realm, &keys) else {
            continue;
        };
        // Unknown signed members also participate. Only formatting may differ.
        ensure!(
            pinned.sequence == current.sequence && jcs(&signed_json::parse(&raw)?) == canonical,
            "profile changed during registration"
        );
        return Ok(current);
    }
    bail!("missing verified profile")
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn authority_cannot_be_changed_by_a_link() {
        assert!(endpoint("https://app.example/issuer", "https", "app.example").is_ok());
        for s in [
            "https://app.example.evil/issuer",
            "https://app.example@host.example/issuer",
            "https://person@app.example/issuer",
            "https://app.example:9999/issuer",
            "https://app.example/issuer?x",
            "http://app.example/issuer",
            "https://app.example/../issuer",
        ] {
            assert!(endpoint(s, "https", "app.example").is_err());
        }
    }
    #[tokio::test]
    async fn reject_other_realm_before_fetch() {
        assert!(
            verified_profile("test@one.example", "two.example", b"{}")
                .await
                .is_err()
        );
    }
}
