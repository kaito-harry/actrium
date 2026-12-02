//! Verify the Service and Front chosen by a signed Realm Profile.
mod dependencies;
pub use dependencies::{
    check_realm_dependencies, check_realm_dependencies_to, check_realm_package_dependencies,
};

use actr_protocol::realm_profile::RealmPackage;
use actr_protocol::{ActrType, PackageSigningKey};
use semver::{Version, VersionReq};

use crate::actor_package::{
    ActorPackageManifest, InspectedActorPackage, KEEL_GUEST_PROFILE_V1,
    inspect_actor_package_bounded,
};
#[cfg(not(target_arch = "wasm32"))]
use crate::oci::{OciArchive, OciLimits, VerifiedOciPackage};
use crate::{PackError, util::sha256_hex};

/// `keys` must come from the accepted Publisher Profile for `reference.type`.
pub fn verify_realm_archive(
    reference: &RealmPackage,
    bytes: &[u8],
    keys: &[PackageSigningKey],
    limit: usize,
) -> Result<InspectedActorPackage, PackError> {
    if bytes.len() > limit {
        return Err(PackError::InvalidPackage(format!(
            "{} is too large. The limit is {limit} bytes.",
            reference.r#type
        )));
    }
    if reference
        .fixed_digest()
        .is_some_and(|digest| sha256_hex(bytes) != digest)
    {
        return Err(PackError::InvalidPackage(format!(
            "{} does not match the selected SHA-256.",
            reference.r#type
        )));
    }
    let verified = inspect_actor_package_bounded(bytes, limit, limit)?;
    let key = trusted_key(reference, &verified.manifest, keys)?;
    verified.verify_signature(&key).map_err(|_| {
        PackError::SignatureVerificationFailed(format!(
            "The signature for {} is invalid.",
            reference.r#type
        ))
    })?;
    verified.manifest.read_privacy_contract(bytes, limit)?;
    verify_archive_actor(reference, &verified.manifest)?;
    Ok(verified)
}

/// Verify a downloadable OCI package from a bounded disk snapshot.
#[cfg(not(target_arch = "wasm32"))]
pub fn verify_realm_oci_archive(
    reference: &RealmPackage,
    source: impl std::io::Read,
    keys: &[PackageSigningKey],
    limits: OciLimits,
    staging_parent: &std::path::Path,
) -> Result<VerifiedOciPackage, PackError> {
    let archive = OciArchive::snapshot_in(source, limits, staging_parent)?;
    let digest = hex::encode(archive.archive_digest());
    if reference.fixed_digest() != Some(digest.as_str()) {
        return Err(PackError::InvalidPackage(format!(
            "{} does not match the selected SHA-256.",
            reference.r#type
        )));
    }
    let manifest = &archive.metadata().manifest;
    verify_archive_actor(reference, manifest)?;
    let key = trusted_key(reference, manifest, keys)?;
    archive.verify(&key, Some(staging_parent))
}

fn trusted_key(
    reference: &RealmPackage,
    manifest: &ActorPackageManifest,
    keys: &[PackageSigningKey],
) -> Result<ed25519_dalek::VerifyingKey, PackError> {
    let untrusted_key = || {
        PackError::SignatureVerificationFailed(format!(
            "The publisher does not trust the signing key for {}.",
            reference.r#type
        ))
    };
    keys.iter()
        .find(|key| {
            key.id == manifest.signature.key_id
                && reference
                    .local_path
                    .as_ref()
                    .is_none_or(|local| local.matches_signing_key(key))
        })
        .ok_or_else(untrusted_key)?
        .verification_key()
        .map_err(|_| untrusted_key())
}

fn verify_archive_actor(
    reference: &RealmPackage,
    manifest: &ActorPackageManifest,
) -> Result<(), PackError> {
    let actual = manifest.actor_type();
    if actual != reference.r#type {
        return Err(PackError::InvalidPackage(format!(
            "You selected {}, but the archive contains {actual}.",
            reference.r#type
        )));
    }
    Ok(())
}

/// Check the signed manifests after both archives have passed `verify_realm_archive`.
/// Platform capabilities and permission grants are still enforced by the loading Host.
pub fn check_realm_pair(
    service: &ActorPackageManifest,
    front: &ActorPackageManifest,
) -> Result<(), PackError> {
    let invalid = |reason: &str| PackError::InvalidPackage(reason.into());
    if !matches!(
        service.workload.profile.as_str(),
        "actr.component/1" | "actr.native/1" | "actr.linked/1" | "actr.oci/1"
    ) {
        return Err(invalid("unsupported Realm Service workload profile"));
    }
    let service_type = ActrType::from_string_repr(&service.actor_type())
        .map_err(|error| PackError::InvalidPackage(error.to_string()))?;
    let front_contract = check_front_service_dependency(front, &service_type)?;
    let matches_export = match service.workload.profile.as_str() {
        "actr.component/1" | "actr.oci/1" => {
            let export = if service.workload.profile == "actr.component/1" {
                service.component_rpc_contract()?
            } else {
                service.rpc_contract()?
            }
            .ok_or_else(|| invalid("Service has no exported RPC Proto"))?;
            service
                .files
                .iter()
                .any(|file| file.path == export && file.sha256 == front_contract.sha256)
        }
        _ => service
            .local_rpc_contracts()
            .any(|file| file.sha256 == front_contract.sha256),
    };
    if !matches_export {
        return Err(invalid(&format!(
            "The RPC definitions in {} and {} do not match.",
            front.actor_type(),
            service.actor_type()
        )));
    }
    Ok(())
}

/// Check the verified Front against the exact Service type selected by its Realm.
pub fn check_front_service_dependency<'a>(
    front: &'a ActorPackageManifest,
    service: &ActrType,
) -> Result<&'a crate::PackageFileEntry, PackError> {
    let invalid = |reason: &str| PackError::InvalidPackage(reason.into());
    if front.workload.profile != KEEL_GUEST_PROFILE_V1 {
        return Err(invalid("unsupported Realm Front workload profile"));
    }
    let dep = front
        .dependencies
        .get("service")
        .filter(|d| d.required)
        .ok_or_else(|| invalid("Front must declare a required service dependency"))?;
    let expected = format!("{}/{}", service.publisher, service.name);
    let constraint = VersionReq::parse(&dep.version)
        .map_err(|_| invalid("invalid Front Service version requirement"))?;
    let version =
        Version::parse(&service.version).map_err(|_| invalid("invalid Service version"))?;
    if dep.actor != expected || !constraint.matches(&version) {
        return Err(invalid(&format!(
            "{} needs {} {}, but {} is selected.",
            front.actor_type(),
            dep.actor,
            dep.version,
            service.to_string_repr()
        )));
    }
    let front_path = dep
        .contract
        .as_deref()
        .filter(|p| p.ends_with(".proto"))
        .ok_or_else(|| invalid("Front service dependency needs an RPC Proto contract"))?;
    front
        .files
        .iter()
        .find(|file| file.role == "contract" && file.path == front_path)
        .ok_or_else(|| invalid("Front does not declare its service dependency's RPC Proto"))
}

/// Authenticate the optional contract carried by an already verified Service archive.
/// This returns evidence for policy evaluation; it does not grant any capability.
pub fn privacy_contract_digest(
    manifest: &ActorPackageManifest,
    archive: &[u8],
    limit: usize,
) -> Result<Option<String>, PackError> {
    Ok(manifest
        .read_privacy_contract(archive, limit)?
        .map(|contract| contract.sha256))
}
