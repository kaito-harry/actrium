//! Add reviewed resources to a publisher-verified OCI package. Only the
//! offline signing step handles a private key.

use super::{
    END_SIZE, InspectedActrPackage, MAX_DIRECTORY_BYTES, MAX_ENTRY_METADATA, MAX_MANIFEST,
    OciLimits, VerifiedOciPackage, ZIP32_SENTINEL, ZIP64_END_SIZE, ZIP64_LOCATOR_SIZE,
    declared_payloads, hash_and_copy, image, invalid, open_zip, require, verify_entries,
};
use crate::{ActrPackageManifest, DEFAULT_MAX_VERIFIED_ENTRIES, PackError, PackageFileEntry};
use ed25519_dalek::{Signer, SigningKey, VerifyingKey};
use std::{
    fs::{self, File},
    io::{self, Read, Seek},
    path::Path,
};

/// Signed archive paths, sizes and digests come from a separately reviewed
/// inventory. Include the inventory itself as an entry when required. Use
/// strictly increasing Unix paths with ASCII letters, digits or `_.+-` in
/// each component. The media type is `application/octet-stream`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Resource {
    pub path: String,
    pub size: u64,
    pub sha256: [u8; 32],
}

/// The outer digest is available only after the ZIP footer has been written.
/// Bind it independently to the deployment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Published {
    pub size: u64,
    pub sha256: [u8; 32],
}

fn valid_name(path: &str) -> bool {
    path.len() < 4096
        && path.split('/').all(|part| {
            (1..=255).contains(&part.len())
                && !matches!(part, "." | "..")
                && part
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._+-".contains(&b))
        })
}

/// Open a Unix-style relative resource path under a trusted root. Walk each
/// component with a pinned directory handle to prevent symlink substitution.
#[cfg(unix)]
pub fn open_resource(root: &Path, name: &str) -> io::Result<File> {
    if !valid_name(name) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid resource path",
        ));
    }
    open_below(root, name)
}

// The manifest already guarantees a normalized relative path. The detached
// resource opener further restricts the alphabet used in its TOML records.
#[cfg(unix)]
pub(super) fn open_below(root: &Path, name: &str) -> io::Result<File> {
    use rustix::fs::{AtFlags, FileType, Mode, OFlags, fstat, open, openat, statat};

    let flags = OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK;
    let directory = flags | OFlags::DIRECTORY;
    let mut dir = open(root, directory, Mode::empty())?;
    let mut parts = name.split('/');
    let leaf = parts
        .next_back()
        .expect("a validated path contains a filename");
    for part in parts {
        dir = openat(dir, part, directory, Mode::empty())?;
    }
    let before = statat(&dir, leaf, AtFlags::SYMLINK_NOFOLLOW)?;
    if FileType::from_raw_mode(before.st_mode) == FileType::RegularFile {
        let file = File::from(openat(dir, leaf, flags, Mode::empty())?);
        let md = fstat(&file)?;
        if FileType::from_raw_mode(md.st_mode) == FileType::RegularFile
            && md.st_nlink == 1
            && md.st_dev == before.st_dev
            && md.st_ino == before.st_ino
        {
            return Ok(file);
        }
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidData,
        "expected a single-link regular file",
    ))
}

// Use the same STORE layout and ZIP64 thresholds as the writer. An offset
// can require a ZIP64 central entry even when every resource fits in 32 bits.
pub(super) fn archive_size(
    manifest: &ActrPackageManifest,
    raw_len: usize,
    limit: u64,
) -> Result<u64, PackError> {
    let mut offset = 0u64;
    let mut central = 0u64;
    let entries = [("manifest.toml", raw_len as u64), ("manifest.sig", 64)]
        .into_iter()
        .chain(manifest.files.iter().map(|f| (f.path.as_str(), f.size)));
    for (path, size) in entries {
        let name = path.len() as u64;
        let sizes = if size >= ZIP32_SENTINEL { 16 } else { 0 };
        let pointer = if offset >= ZIP32_SENTINEL { 8 } else { 0 };
        let extra = |n: u64| if n == 0 { 0 } else { n + 4 };
        let metadata = name + extra(sizes + pointer);
        require(
            metadata <= MAX_ENTRY_METADATA,
            "oversized ZIP entry metadata",
        )?;
        central += 46 + metadata;
        require(central <= MAX_DIRECTORY_BYTES, "oversized ZIP directory")?;
        offset = offset
            .checked_add(30 + name + extra(sizes))
            .and_then(|v| v.checked_add(size))
            .ok_or_else(|| invalid("resource size overflow"))?;
    }
    let footer = END_SIZE
        + if offset > ZIP32_SENTINEL {
            ZIP64_END_SIZE + ZIP64_LOCATOR_SIZE
        } else {
            0
        };
    offset
        .checked_add(central + footer)
        .filter(|n| *n <= limit.min(crate::MAX_ARCHIVE_BYTES))
        .ok_or_else(|| invalid("archive including ZIP headers exceeds its byte limit"))
}

/// Append a canonical sequence of resource records after the exact signed
/// base manifest. The caller must verify the code-only package first.
pub fn prepare(
    base: &VerifiedOciPackage,
    ordered: &[Resource],
    limits: OciLimits,
) -> Result<Vec<u8>, PackError> {
    let limits = limits.capped();
    let original = base.manifest();
    require(
        !ordered.is_empty()
            && ordered.len() <= DEFAULT_MAX_VERIFIED_ENTRIES.saturating_sub(original.files.len())
            && original.files.iter().all(|f| f.role != "resource"),
        "expected a code-only base and a bounded resource list",
    )?;
    let mut expected = original.clone();
    let mut raw = base.verification().manifest_raw.clone();
    let mut previous = "";
    for resource in ordered {
        let path = resource.path.as_str();
        require(
            valid_name(path) && path > previous,
            "invalid or unordered resource path",
        )?;
        previous = path;
        let size = resource.size;
        let sha256 = hex::encode(resource.sha256);
        // The restricted ASCII path grammar needs no TOML escaping.
        let record = format!(
            "\n[[files]]\npath = \"{path}\"\nrole = \"resource\"\nmedia-type = \"application/octet-stream\"\nsize = {size}\nsha256 = \"{sha256}\"\n"
        );
        require(
            raw.len() + record.len() <= MAX_MANIFEST,
            "OCI manifest exceeds 1 MiB",
        )?;
        raw.extend_from_slice(record.as_bytes());
        expected.files.push(PackageFileEntry {
            path: path.into(),
            role: "resource".into(),
            media_type: "application/octet-stream".into(),
            size,
            sha256,
        });
    }
    declared_payloads(&expected)?;
    archive_size(&expected, raw.len(), limits.archive_bytes)?;
    // A previously verified base may have come from a less restrictive
    // deployment. Never authorize an extension under a smaller unchecked cap.
    if limits.unpacked_layer_bytes < base.unpacked_limit {
        image::verify(original, base.staging.path(), limits.unpacked_layer_bytes)?;
    }
    let parsed = ActrPackageManifest::from_toml(
        std::str::from_utf8(&raw).map_err(|_| invalid("manifest is not UTF-8"))?,
    )?;
    require(
        parsed == expected,
        "resource extension changed the base package",
    )?;
    Ok(raw)
}

/// Sign only bytes reconstructed from the independently trusted base and
/// inventory. Do not derive the reviewed list from the worker's proposal.
pub fn sign(
    base: &VerifiedOciPackage,
    ordered: &[Resource],
    prepared: &[u8],
    key: &SigningKey,
    limits: OciLimits,
) -> Result<[u8; 64], PackError> {
    require(
        key.verifying_key().to_bytes() == base.verification().signing_public_key
            && prepared == prepare(base, ordered, limits)?,
        "unapproved signer or resource manifest",
    )?;
    Ok(key.sign(prepared).to_bytes())
}

fn authorized(
    base: &VerifiedOciPackage,
    raw: &[u8],
    signature: &[u8; 64],
    limits: OciLimits,
) -> Result<ActrPackageManifest, PackError> {
    require(raw.len() <= MAX_MANIFEST, "oversized resource manifest")?;
    let key = VerifyingKey::from_bytes(&base.verification().signing_public_key)
        .map_err(|_| invalid("invalid publisher key"))?;
    let metadata = InspectedActrPackage {
        manifest: ActrPackageManifest::from_toml(
            std::str::from_utf8(raw).map_err(|_| invalid("manifest is not UTF-8"))?,
        )?,
        manifest_raw: raw.to_vec(),
        signature_raw: signature.to_vec(),
    };
    metadata.verify_signature(&key)?;
    let manifest = metadata.manifest;
    let mut entries = Vec::new();
    for entry in manifest.files.iter().skip(base.manifest().files.len()) {
        let mut sha256 = [0; 32];
        hex::decode_to_slice(&entry.sha256, &mut sha256)
            .map_err(|_| invalid("invalid resource digest"))?;
        entries.push(Resource {
            path: entry.path.clone(),
            size: entry.size,
            sha256,
        });
    }
    require(
        prepare(base, &entries, limits)? == raw,
        "noncanonical resource extension or altered base",
    )?;
    Ok(manifest)
}

/// Assemble the approved package without a signing key. Each source is
/// opened once and consumed through EOF. Return an I/O error from a reader
/// to cancel the operation. The destination directory must be trusted.
pub fn assemble<R: Read>(
    base: &VerifiedOciPackage,
    prepared: &[u8],
    signature: &[u8; 64],
    open: impl FnMut(&str) -> io::Result<R>,
    destination: &Path,
    limits: OciLimits,
) -> Result<Published, PackError> {
    let limits = limits.capped();
    let manifest = authorized(base, prepared, signature, limits)?;
    let parent = destination
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    require(!destination.try_exists()?, "destination already exists")?;
    let mut temp = tempfile::NamedTempFile::new_in(parent)?;
    let file = temp.as_file_mut();
    super::write_archive(
        &mut *file,
        &manifest,
        prepared,
        signature,
        limits,
        base.staging.path(),
        open,
    )?;
    let expected = file.metadata()?.len();
    verify_entries(&mut open_zip(file.try_clone()?)?, &manifest)?;
    file.rewind()?;
    let (sha256, size) = hash_and_copy(&mut *file, io::sink(), expected)?;
    require(size == expected, "truncated resource archive")?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(fs::Permissions::from_mode(0o444))?;
    }
    file.sync_all()?;
    #[cfg(target_os = "linux")]
    let _ = rustix::fs::fadvise(&*file, 0, None, rustix::fs::Advice::DontNeed);
    temp.persist_noclobber(destination).map_err(|e| e.error)?;
    #[cfg(unix)]
    File::open(parent)?.sync_all()?;
    Ok(Published { size, sha256 })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::oci::{OciArchive, pack_oci_package};
    use sha2::{Digest, Sha256};
    use std::io::Cursor;

    fn fixture() -> (VerifiedOciPackage, SigningKey) {
        let dir = tempfile::tempdir().unwrap();
        let key = SigningKey::from_bytes(&[21; 32]);
        let manifest = super::super::tests::image_fixture(
            dir.path(),
            format!("sha256:{}", hex::encode(Sha256::digest([0; 1024]))),
        );
        let limits = OciLimits::default();
        let bytes = pack_oci_package(manifest, dir.path(), &key, Cursor::new(Vec::new()), limits)
            .unwrap()
            .into_inner();
        let package = OciArchive::snapshot(bytes.as_slice(), limits)
            .unwrap()
            .verify(&key.verifying_key(), None)
            .unwrap();
        (package, key)
    }

    fn resource(path: &str, data: &[u8]) -> Resource {
        Resource {
            path: path.into(),
            size: data.len() as u64,
            sha256: Sha256::digest(data).into(),
        }
    }

    #[test]
    fn stream_signed_metadata_and_payloads_without_replacing_a_destination() {
        let (base, key) = fixture();
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("output.actr");
        let limits = OciLimits::default();
        let index = b"declared list\n";
        let binary = b"\x00\x01\xff\xf8";
        let files = [
            resource("resources/index", index),
            resource("resources/model/shard-1", binary),
        ];
        let raw = prepare(&base, &files, limits).unwrap();
        assert!(raw.starts_with(&base.verification().manifest_raw));
        let sig = sign(&base, &files, &raw, &key, limits).unwrap();
        let input = |name: &str| {
            Ok(if name == "resources/index" {
                index.as_slice()
            } else {
                binary.as_slice()
            })
        };
        let receipt = assemble(&base, &raw, &sig, input, &target, limits).unwrap();
        let bytes = fs::read(&target).unwrap();
        assert_eq!(receipt.size, bytes.len() as u64);
        assert_eq!(receipt.sha256, <[u8; 32]>::from(Sha256::digest(&bytes)));
        #[cfg(unix)]
        {
            use crate::oci::resources::{LocalPackage, ResourceLimits};
            let mut local = LocalPackage::verify(
                File::open(&target).unwrap(),
                &key.verifying_key(),
                receipt.sha256,
                ResourceLimits {
                    oci: limits,
                    staging_bytes: base.manifest().files[0].size,
                    resource_bytes: (index.len() + binary.len()) as u64,
                },
                dir.path(),
                || Ok(()),
            )
            .unwrap();
            assert_eq!(local.resource_metadata("resources/index").unwrap(), index);
            assert_eq!(local.package().verification().manifest_raw, raw);
        }
        let verified = OciArchive::snapshot(bytes.as_slice(), limits)
            .unwrap()
            .verify(&key.verifying_key(), None)
            .unwrap();
        assert_eq!(verified.verification().manifest_raw, raw);
        assert_eq!(
            verified.read_metadata("resources/model/shard-1").unwrap(),
            binary
        );
        assert!(assemble(&base, &raw, &sig, input, &target, limits).is_err());
        assert_eq!(fs::read(&target).unwrap(), bytes);
        let mut budget = limits;
        budget.archive_bytes = receipt.size;
        assert_eq!(prepare(&base, &files, budget).unwrap(), raw);
        let second = dir.path().join("same.actr");
        assert_eq!(
            assemble(&base, &raw, &sig, input, &second, budget)
                .unwrap()
                .sha256,
            receipt.sha256
        );
        budget.archive_bytes -= 1;
        assert!(prepare(&base, &files, budget).is_err());
        assert!(assemble(&base, &raw, &sig, input, &dir.path().join("small"), budget).is_err());
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 2);
    }

    #[test]
    fn signed_inventory_covers_a_large_final_resource_after_multiple_zip64_offsets() {
        let (base, key) = fixture();
        let limits = OciLimits::default();
        let mut files = vec![resource("resources/index", b"index")];
        files.extend((0..55).map(|i| Resource {
            path: format!("resources/parts/{i:02}"),
            size: 1_u64 << 30,
            sha256: [i; 32],
        }));
        files.push(Resource {
            path: "resources/runtime.squashfs".into(),
            size: 32_u64 << 30,
            sha256: [255; 32],
        });

        // Check the signed metadata and STORE overhead without allocating payloads.
        let raw = prepare(&base, &files, limits).unwrap();
        let sig = sign(&base, &files, &raw, &key, limits).unwrap();
        let manifest = authorized(&base, &raw, &sig, limits).unwrap();
        let payloads = &manifest.files[base.manifest().files.len()..];
        assert_eq!(payloads.len(), files.len());
        for (actual, approved) in payloads.iter().zip(&files) {
            assert_eq!(actual.path, approved.path);
            assert_eq!(actual.sha256, hex::encode(approved.sha256));
            assert_eq!(actual.size, approved.size);
        }
        let exact = archive_size(&manifest, raw.len(), limits.archive_bytes).unwrap();
        assert!(exact > (87_u64 << 30));
        let too_small = OciLimits {
            archive_bytes: exact - 1,
            ..limits
        };
        assert!(authorized(&base, &raw, &sig, too_small).is_err());
        files.last_mut().unwrap().sha256[0] ^= 1;
        assert!(sign(&base, &files, &raw, &key, limits).is_err());
        files.pop();
        assert!(sign(&base, &files, &raw, &key, limits).is_err());
    }

    #[test]
    fn reject_unsafe_or_ambiguous_inventory_and_overflow_before_signing() {
        let (base, key) = fixture();
        let limits = OciLimits::default();
        let one = resource("resources/a", b"x");
        let two = resource("resources/b", b"y");
        for path in [
            "",
            "../bad",
            "resources//a",
            "/absolute",
            "a/./b",
            "a\\b",
            "a\n",
            "a/../b",
            "a\"b",
            "C:/alias",
            "manifest.sig",
            "manifest.toml/path",
            "bin",
            "bin/echo.oci.tar",
            "bin/echo.oci.tar/evil",
        ] {
            assert!(
                prepare(&base, &[resource(path, b"x")], limits).is_err(),
                "{path:?}"
            );
        }
        for entries in [
            vec![],
            vec![one.clone(), one.clone()],
            vec![two.clone(), one.clone()],
            vec![one.clone(), resource("resources/a/sub", b"")],
            vec![Resource {
                size: u64::MAX,
                ..one.clone()
            }],
            vec![Resource {
                size: limits.archive_bytes,
                ..one.clone()
            }],
            vec![one.clone(); crate::DEFAULT_MAX_VERIFIED_ENTRIES],
        ] {
            assert!(prepare(&base, &entries, limits).is_err());
        }
        let raw = prepare(&base, std::slice::from_ref(&one), limits).unwrap();
        let other = SigningKey::from_bytes(&[24; 32]);
        assert!(sign(&base, std::slice::from_ref(&one), &raw, &other, limits).is_err());
        assert!(sign(&base, &[two], &raw, &key, limits).is_err());
    }

    #[test]
    fn stricter_layer_policy_applies_to_previously_verified_bases() {
        let (base, key) = fixture();
        let files = [resource("resources/data", b"x")];
        let exact = OciLimits {
            unpacked_layer_bytes: 1024,
            ..OciLimits::default()
        };
        let raw = prepare(&base, &files, exact).unwrap();
        let sig = sign(&base, &files, &raw, &key, exact).unwrap();
        let small = OciLimits {
            unpacked_layer_bytes: 1023,
            ..exact
        };
        assert!(prepare(&base, &files, small).is_err());
        assert!(sign(&base, &files, &raw, &key, small).is_err());
        let dir = tempfile::tempdir().unwrap();
        let output = dir.path().join("out.actr");
        let unexpected =
            |_: &str| -> io::Result<&[u8]> { panic!("invalid policy reached the source") };
        assert!(assemble(&base, &raw, &sig, unexpected, &output, small).is_err());
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);
    }

    #[test]
    fn reject_resigned_base_drift_corrupt_sources_and_partial_output() {
        let (base, key) = fixture();
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("out.actr");
        let limits = OciLimits::default();
        let files = [resource("resources/binary", b"good")];
        let raw = prepare(&base, &files, limits).unwrap();
        let signature = sign(&base, &files, &raw, &key, limits).unwrap();
        for bad in [b"bad!".as_slice(), b"goo", b"good++"] {
            assert!(assemble(&base, &raw, &signature, |_| Ok(bad), &target, limits).is_err());
            assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);
        }
        let unexpected =
            |_: &str| -> io::Result<&[u8]> { panic!("invalid approval reached the source") };
        let changed = String::from_utf8(raw.clone())
            .unwrap()
            .replace("OciEcho", "NewEcho")
            .into_bytes();
        let rogue = key.sign(&changed).to_bytes();
        assert!(sign(&base, &files, &changed, &key, limits).is_err());
        assert!(assemble(&base, &changed, &rogue, unexpected, &target, limits).is_err());
        assert!(assemble(&base, &raw, &[0; 64], unexpected, &target, limits).is_err());
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);
    }

    #[test]
    fn race_and_cancellation_never_replace_a_published_file() {
        let (base, key) = fixture();
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("pending.actr");
        let limits = OciLimits::default();
        let files = [resource("resources/data", b"verified")];
        let raw = prepare(&base, &files, limits).unwrap();
        let sig = sign(&base, &files, &raw, &key, limits).unwrap();
        let cancel = |_: &str| -> io::Result<File> { Err(io::Error::other("cancelled")) };
        assert!(assemble(&base, &raw, &sig, cancel, &target, limits).is_err());
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);
        let race = |_: &str| {
            fs::write(&target, b"earlier")?;
            Ok(b"verified".as_slice())
        };
        assert!(assemble(&base, &raw, &sig, race, &target, limits).is_err());
        assert_eq!(fs::read(target).unwrap(), b"earlier");
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
    }

    #[test]
    fn exact_archive_budget_counts_zip64_sizes_offsets_and_footer() {
        let (base, _) = fixture();
        let limits = OciLimits::default();
        let max = crate::MAX_ARCHIVE_BYTES;
        assert_eq!(limits.archive_bytes, max);
        let mut files = [
            Resource {
                path: "resources/shard".into(),
                size: max,
                sha256: [1; 32],
            },
            resource("resources/tail", b"end"),
        ];
        let larger = OciLimits {
            archive_bytes: u64::MAX,
            ..limits
        };
        assert!(prepare(&base, &files, larger).is_err());
        // Stay below the cap while measuring the fixed ZIP64 overhead.
        let margin = 1 << 20;
        files[0].size -= margin;
        let raw = prepare(&base, &files, limits).unwrap();
        let manifest = ActrPackageManifest::from_toml(std::str::from_utf8(&raw).unwrap()).unwrap();
        let overhead = archive_size(&manifest, raw.len(), max).unwrap() - (max - margin);
        files[0].size = max - overhead;
        assert!(prepare(&base, &files, limits).is_ok());
        files[0].size += 1;
        assert!(prepare(&base, &files, limits).is_err());
        files[0].size -= 2;
        assert!(prepare(&base, &files, limits).is_ok());
    }

    #[test]
    #[ignore = "streams a real 4 GiB + 1 resource to a disposable archive"]
    fn zip64_large_resource_followed_by_a_small_entry() {
        let (base, key) = fixture();
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("large.actr");
        let limits = OciLimits::default();
        let size = (1u64 << 32) + 1;
        let shard = || io::repeat(0).take(size);
        let (sha256, count) = hash_and_copy(shard(), io::sink(), size).unwrap();
        assert_eq!(count, size);
        let files = [
            Resource {
                path: "resources/shard".into(),
                size,
                sha256,
            },
            resource("resources/tail", &[0; 3]),
        ];
        let raw = prepare(&base, &files, limits).unwrap();
        let sig = sign(&base, &files, &raw, &key, limits).unwrap();
        let receipt = assemble(
            &base,
            &raw,
            &sig,
            |n| Ok(io::repeat(0).take(if n == "resources/shard" { size } else { 3 })),
            &target,
            limits,
        )
        .unwrap();
        assert_eq!(fs::metadata(&target).unwrap().len(), receipt.size);
        let mut archive = open_zip(File::open(&target).unwrap()).unwrap();
        assert!(archive.central_directory_start() > u32::MAX as u64);
        assert_eq!(archive.by_name("resources/shard").unwrap().size(), size);
        let mut tail = archive.by_name("resources/tail").unwrap();
        assert!(tail.header_start() > u32::MAX as u64);
        let mut data = [1; 3];
        tail.read_exact(&mut data).unwrap();
        assert_eq!(data, [0; 3]);
    }

    #[cfg(unix)]
    #[test]
    fn opens_only_single_link_regular_files_below_the_trusted_root() {
        use std::os::unix::fs::symlink;
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        fs::create_dir(root.join("data")).unwrap();
        let file = root.join("data/binary");
        fs::write(&file, b"known").unwrap();
        symlink(&file, root.join("soft")).unwrap();
        symlink(root.join("data"), root.join("indirect")).unwrap();
        assert!(open_resource(&root, "data/binary").is_ok());
        for path in [
            "soft",
            "indirect/binary",
            "data",
            "data//binary",
            "../binary",
        ] {
            assert!(open_resource(&root, path).is_err());
        }
        fs::hard_link(&file, root.join("hard")).unwrap();
        assert!(open_resource(&root, "data/binary").is_err());
    }
}
