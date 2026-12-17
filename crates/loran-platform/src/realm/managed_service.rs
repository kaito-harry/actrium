//! Package-reference-scoped, non-Owner managed Service authorization.
//!
//! All consumers must recheck the accepted Profile, not just the enrollment key.
use actr_protocol::app_profile::{AppPackageSelection, AppProfile, AppStatus, MembershipMode};
use std::collections::BTreeSet;

#[cfg(test)]
pub(crate) mod tests;

#[derive(Debug, sqlx::FromRow)]
pub struct Authorization {
    pub package_ref: String,
    pub package_digest: String,
    pub profile_sequence: i64,
    pub actr_type: String,
    pub manifest_digest: Vec<u8>,
    pub actr_public_key: Option<Vec<u8>>,
    pub document: String,
    pub active: bool,
}

impl Authorization {
    pub async fn load<'e>(
        db: impl sqlx::SqliteExecutor<'e>,
        realm: &str,
        key_id: &str,
    ) -> Result<Option<Self>, sqlx::Error> {
        sqlx::query_as(
            "SELECT c.package_ref,c.package_digest,c.profile_sequence,c.actr_type,
                    c.manifest_digest,c.actr_public_key,COALESCE(p.document,'') AS document,
                    (k.revoked_at IS NULL AND m.status='active' AND m.role='viewer'
                     AND r.status='active' AND r.enabled=1
                     AND (r.expires_at IS NULL OR r.expires_at>unixepoch())) AS active
             FROM managed_service_client c
             JOIN realm_client_key k ON k.realm=c.realm AND k.key_id=c.client_key_id
             JOIN realm_member m ON m.realm=k.realm AND m.member_id=k.member_id
             JOIN realm r ON r.name=c.realm
             LEFT JOIN realm_profile p ON p.realm=c.realm
             WHERE c.realm=? AND c.client_key_id=?",
        )
        .bind(realm)
        .bind(key_id)
        .fetch_optional(db)
        .await
    }

    /// Later Profiles may rotate issuer keys or update the Front without
    /// reenrolling unchanged Services. A removed/rebound slot is never guessed.
    pub fn selection(&self, realm: &str) -> Result<AppPackageSelection, String> {
        let profile: AppProfile =
            serde_json::from_str(&self.document).map_err(|_| "invalid managed App Profile")?;
        if !self.active
            || profile.app.name != realm
            || profile.app.status != AppStatus::Active
            || profile.policy.membership != MembershipMode::InviteOnly
            || self.profile_sequence < 0
            || profile.sequence < self.profile_sequence as u64
            || self.manifest_digest.len() != 32
            || self
                .actr_public_key
                .as_ref()
                .is_some_and(|key| key.len() != 32)
        {
            return Err("managed Service authorization no longer applies".into());
        }
        let selection = profile.selection.ok_or("managed App has no selection")?;
        selection.check()?;
        let package = selection
            .packages
            .get(&self.package_ref)
            .ok_or("managed Service package was removed")?;
        if self.package_ref == selection.front_package
            || package.r#type != self.actr_type
            || package.fixed_digest() != Some(self.package_digest.as_str())
            || selection
                .packages
                .values()
                .map(|p| &p.r#type)
                .collect::<BTreeSet<_>>()
                .len()
                != selection.packages.len()
        {
            return Err("managed Service package binding changed or is ambiguous".into());
        }
        Ok(selection)
    }

    /// Agent peer ACLs are bidirectional, but only across a signed *direct*
    /// dependency edge. In particular the Front has no blanket internal access.
    pub fn allowed_sources(&self, realm: &str) -> Result<BTreeSet<String>, String> {
        let selection = self.selection(realm)?;
        if let Some(caller) = selection.service_caller {
            return Ok(BTreeSet::from([caller]));
        }
        let package = &selection.packages[&self.package_ref];
        Ok(selection
            .packages
            .iter()
            .filter(|(name, other)| {
                package.dependencies.values().any(|target| target == *name)
                    || other
                        .dependencies
                        .values()
                        .any(|target| target == &self.package_ref)
            })
            .map(|(_, package)| package.r#type.clone())
            .collect())
    }
}
