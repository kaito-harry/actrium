use super::AppProfilePackage;
use serde::{Deserialize, Deserializer, Serialize, de};
use std::collections::{BTreeMap, BTreeSet};

/// A conditional package release based on a specific accepted Profile.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FrontUpdate {
    pub operation_id: String,
    pub expected_sequence: u64,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub rollback: bool,
}

impl FrontUpdate {
    pub fn check(&self) -> Result<(), String> {
        if self.operation_id.len() != 32
            || !self
                .operation_id
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        {
            return Err("operation_id must be 32 lowercase hex digits".into());
        }
        if self.expected_sequence >= super::MAX_EXACT_INTEGER {
            return Err("expected_sequence is out of range".into());
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PackageSelectionChange {
    Front,
    Service,
}

/// A complete, atomic selection. Serialized directly into the Profile or management envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppPackageSelection {
    pub primary_package: String,
    /// Omitted only for an independently deployed, digest-pinned Service.
    #[serde(
        default,
        skip_serializing_if = "String::is_empty",
        deserialize_with = "front_name"
    )]
    pub front_package: String,
    /// Exact same-Realm Actor type allowed to call a standalone Service.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present_caller"
    )]
    pub service_caller: Option<String>,
    pub packages: BTreeMap<String, AppProfilePackage>,
}

fn present_caller<'de, D: Deserializer<'de>>(d: D) -> Result<Option<String>, D::Error> {
    String::deserialize(d).map(Some)
}

fn front_name<'de, D: Deserializer<'de>>(d: D) -> Result<String, D::Error> {
    let name = String::deserialize(d)?;
    if name.is_empty() {
        return Err(de::Error::custom("empty package reference"));
    }
    Ok(name)
}

impl AppPackageSelection {
    /// Serde's flattened Option silently treats partial objects as absent. Only zero fields is absent.
    pub fn deserialize_optional<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Self>, D::Error> {
        fn present<'de, D: Deserializer<'de>, T: Deserialize<'de>>(
            d: D,
        ) -> Result<Option<T>, D::Error> {
            T::deserialize(d).map(Some)
        }
        fn package_map<'de, D: Deserializer<'de>>(
            d: D,
        ) -> Result<Option<BTreeMap<String, AppProfilePackage>>, D::Error> {
            let value = crate::signed_json::deserialize(d)?;
            serde_json::from_value(value)
                .map(Some)
                .map_err(de::Error::custom)
        }
        #[derive(Deserialize)]
        struct Fields {
            #[serde(default, deserialize_with = "present")]
            primary_package: Option<String>,
            #[serde(default, deserialize_with = "present")]
            front_package: Option<String>,
            #[serde(default, deserialize_with = "present")]
            service_caller: Option<String>,
            #[serde(default, deserialize_with = "package_map")]
            packages: Option<BTreeMap<String, AppProfilePackage>>,
        }
        let fields = Fields::deserialize(d)?;
        match (
            fields.primary_package,
            fields.front_package,
            fields.service_caller,
            fields.packages,
        ) {
            (None, None, None, None) => Ok(None),
            (Some(primary_package), None, Some(caller), Some(packages)) => {
                let selection = Self {
                    primary_package,
                    front_package: String::new(),
                    service_caller: Some(caller),
                    packages,
                };
                selection.primary_service().map_err(de::Error::custom)?;
                Ok(Some(selection))
            }
            (Some(primary_package), Some(front_package), None, Some(packages))
                if !front_package.is_empty() =>
            {
                let selection = Self {
                    primary_package,
                    front_package,
                    service_caller: None,
                    packages,
                };
                selection.check().map_err(de::Error::custom)?;
                Ok(Some(selection))
            }
            _ => Err(de::Error::custom(
                "supply primary_package, packages and exactly one of front_package or service_caller",
            )),
        }
    }

    /// Require a standalone, downloadable Service without any implicit dependencies.
    pub fn primary_service(&self) -> Result<&AppProfilePackage, String> {
        let p = self
            .packages
            .get(&self.primary_package)
            .ok_or("missing primary service")?;
        if !self.front_package.is_empty()
            || self.packages.len() != 1
            || !crate::uri::is_realm_id(&self.primary_package)
            || p.local_path.is_some()
            || !p.dependencies.is_empty()
            || !p.sha256.bytes().any(|b| b != b'0')
        {
            return Err("expected one pinned service".into());
        }
        p.check()?;
        let caller = self
            .service_caller
            .as_deref()
            .ok_or("missing service caller")?;
        let ty = crate::ActrType::from_string_repr(caller).map_err(|e| e.to_string())?;
        ty.validate().map_err(|e| e.to_string())?;
        if caller == p.r#type || caller.contains('*') || caller != ty.to_string_repr() {
            return Err("invalid standalone caller".into());
        }
        Ok(p)
    }

    /// Resolve the primary package in a validated standalone or paired selection.
    pub fn service(&self) -> Result<&AppProfilePackage, String> {
        if self.front_package.is_empty() {
            self.primary_service()
        } else {
            self.selected().map(|pair| pair.0)
        }
    }

    /// Resolve the Service and Front in that order.
    pub fn selected(&self) -> Result<(&AppProfilePackage, &AppProfilePackage), String> {
        if self.service_caller.is_some() {
            return Err("unexpected standalone caller in paired selection".into());
        }
        let lookup = |name: &str| {
            self.packages
                .get(name)
                .ok_or_else(|| format!("unknown package reference {name:?}"))
        };
        let primary = lookup(&self.primary_package)?;
        let front = lookup(&self.front_package)?;
        if primary.r#type == front.r#type {
            return Err(
                "Service and Front must select distinct entries with different Actr types".into(),
            );
        }
        Ok((primary, front))
    }

    pub fn check(&self) -> Result<(), String> {
        if self.front_package.is_empty() {
            return self.primary_service().map(|_| ());
        }
        if !(2..=32).contains(&self.packages.len()) {
            return Err("packages must contain 2 to 32 entries".into());
        }
        self.selected()?;
        if self.packages[&self.front_package]
            .dependencies
            .get("service")
            .is_some_and(|target| target != &self.primary_package)
        {
            return Err("Front service dependency must select primary_package".into());
        }
        let mut digests = BTreeMap::new();
        for (name, package) in &self.packages {
            if !crate::uri::is_realm_id(name) {
                return Err(format!("invalid package reference {name:?}"));
            }
            package
                .check()
                .map_err(|e| format!("packages[{name}]: {e}"))?;
            if package.local_path.is_some()
                && (name != &self.front_package
                    || package.dependencies.get("service") != Some(&self.primary_package))
            {
                return Err(
                    "local_path is only allowed on the selected Front with a Service binding"
                        .into(),
                );
            }
            if digests
                .insert(&package.r#type, &package.sha256)
                .is_some_and(|old| old != &package.sha256)
            {
                return Err(format!("conflicting digest for {}", package.r#type));
            }
            for (alias, target) in &package.dependencies {
                if alias.is_empty() || alias.trim() != alias {
                    return Err(format!(
                        "packages[{name}].dependencies has an empty or untrimmed alias"
                    ));
                }
                if !self.packages.contains_key(target) {
                    return Err(format!(
                        "Package {name} needs {alias}, but the selection has no package named {target}."
                    ));
                }
            }
        }
        Ok(())
    }

    pub fn check_successor(&self, next: &Self) -> Result<(), String> {
        if self.front_package.is_empty() || next.front_package.is_empty() {
            let old = self.primary_service()?;
            let new = next.primary_service()?;
            old.check_primary_successor(new)?;
            if old.r#type == new.r#type && old.sha256 != new.sha256 {
                return Err("changed digest for the same service version".into());
            }
            return Ok(());
        }
        let (service, front) = self.selected()?;
        let (next_service, next_front) = next.selected()?;
        if !service.same_program(next_service)? && front.r#type == next_front.r#type {
            return Err(format!(
                "The Service changed from {} to {}. Choose a different Front package or version too.",
                service.r#type, next_service.r#type
            ));
        }
        let digests: BTreeMap<_, _> = self
            .packages
            .values()
            .filter_map(|p| p.fixed_digest().map(|digest| (&p.r#type, digest)))
            .collect();
        for p in next.packages.values() {
            if let Some(digest) = p.fixed_digest()
                && digests.get(&p.r#type).is_some_and(|old| *old != digest)
            {
                return Err(format!(
                    "{} is already published with different contents. Publish a new version.",
                    p.r#type
                ));
            }
        }
        Ok(())
    }

    /// A Front release must preserve the primary Service and all packages
    /// reachable through its signed dependency selection.
    pub fn check_unchanged_service(&self, next: &Self) -> Result<(), String> {
        self.selected()?;
        next.selected()?;
        if let Some(package) = self.changed_service_package(next)? {
            return Err(format!(
                "Service package {package} changed. Submit the complete selection with actr app update."
            ));
        }
        Ok(())
    }

    fn changed_service_package(&self, next: &Self) -> Result<Option<&str>, String> {
        if self.primary_package != next.primary_package {
            return Ok(Some(&self.primary_package));
        }
        let mut pending = vec![self.primary_package.as_str()];
        let mut checked = BTreeSet::new();
        while let Some(reference) = pending.pop() {
            if !checked.insert(reference) {
                continue;
            }
            let old = self
                .packages
                .get(reference)
                .ok_or_else(|| format!("unknown Service package reference {reference:?}"))?;
            if next.packages.get(reference) != Some(old) {
                return Ok(Some(reference));
            }
            pending.extend(old.dependencies.values().map(String::as_str));
        }
        Ok(None)
    }

    /// Identify a release from the accepted and proposed selections.
    pub fn release_change(&self, next: &Self) -> Result<Option<PackageSelectionChange>, String> {
        self.check_successor(next)?;
        if self == next {
            return Ok(None);
        }
        if self.front_package.is_empty() || self.changed_service_package(next)?.is_some() {
            return Ok(Some(PackageSelectionChange::Service));
        }
        Ok(Some(PackageSelectionChange::Front))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn selection() -> AppPackageSelection {
        serde_json::from_value(json!({
            "primary_package": "service",
            "front_package": "front",
            "packages": {
                "service": {
                    "href": "https://publisher.example/service.actr",
                    "sha256": "a".repeat(64),
                    "type": "publisher.example/service@1.0.0"
                },
                "front": {
                    "href": "front.actr",
                    "type": "publisher.example/front@1.0.0",
                    "dependencies": { "service": "service" },
                    "local_path": {
                        "signing_key_id": "actr-pub-0123456789abcdef",
                        "allow_rebuild": true
                    }
                }
            }
        }))
        .unwrap()
    }

    #[test]
    fn standalone_selection_is_complete_and_cannot_drop_a_required_peer() {
        let pair = selection();
        let mut single = pair.clone();
        single.front_package.clear();
        single.service_caller = Some("publisher.example/client@1.0.0".into());
        single.packages.remove("front");
        single.check().unwrap();
        let v = serde_json::to_value(&single).unwrap();
        assert!(v.get("front_package").is_none());
        assert_eq!(
            AppPackageSelection::deserialize_optional(v).unwrap(),
            Some(single.clone())
        );
        assert!(single.selected().is_err());
        for caller in [None, Some("*"), Some("publisher.example/service@1.0.0")] {
            let mut broken = single.clone();
            broken.service_caller = caller.map(str::to_owned);
            assert!(broken.check().is_err());
        }
        assert!(pair.check_successor(&single).is_err());
        assert!(single.check_successor(&pair).is_err());
        assert!(pair.primary_service().is_err());
        let mut changed = single.clone();
        changed.packages.get_mut("service").unwrap().sha256 = "b".repeat(64);
        assert!(single.check_successor(&changed).is_err());
        let mut dependent = single.clone();
        dependent
            .packages
            .get_mut("service")
            .unwrap()
            .dependencies
            .insert("extra".into(), "service".into());
        assert!(dependent.check().is_err());
        let mut partial = pair;
        partial.front_package.clear();
        assert!(partial.check().is_err());
    }

    #[test]
    fn local_front_requires_an_explicit_service_binding_and_safe_hint() {
        let mut selection = selection();
        selection.check().unwrap();
        assert_eq!(selection.selected().unwrap().1.fixed_digest(), None);

        selection.packages.get_mut("front").unwrap().href = "/Users/test/My App/front.actr".into();
        selection.check().unwrap();
        for invalid in [
            "project/front.actr",
            "//server/share/front.actr",
            "file:///Users/test/front.actr",
            "/Users/test/../front.actr",
            "/Users/test/%2e%2e/front.actr",
            "/Users/test//front.actr",
            "/Users/test/.actr",
            "/Users/test/front.unsigned",
            "/dev/front.actr",
            "/EtC/front.actr",
            "/Library/front.actr",
            "/System/Library/front.actr",
            "/System/Volumes/Data/Users/test/front.actr",
            "/private/etc/front.actr",
            "/private/var/root/front.actr",
            "/Users/test/\nfront.actr",
            "/Users/test/\u{202e}front.actr",
        ] {
            selection.packages.get_mut("front").unwrap().href = invalid.into();
            assert!(selection.check().is_err(), "{invalid:?}");
        }

        let front = selection.packages.get_mut("front").unwrap();
        front.href = "front.actr".into();
        front.dependencies.clear();
        assert!(selection.check().is_err());
    }

    #[test]
    fn rebuild_permission_does_not_apply_to_downloads_or_services() {
        let mut selection = selection();
        let local = selection.packages["front"].local_path.clone();
        selection.packages.get_mut("service").unwrap().local_path = local;
        assert!(selection.check().is_err());

        let mut selection = self::selection();
        let front = selection.packages.get_mut("front").unwrap();
        front.href = "https://publisher.example/front.actr".into();
        front.local_path = None;
        assert!(selection.check().is_err());
    }
}
