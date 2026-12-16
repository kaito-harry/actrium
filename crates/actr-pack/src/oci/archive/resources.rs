//! Authenticate a pre-positioned OCI archive without duplicating large resources.
//! The owner of the spool must control its directory and exclude untrusted writers.
//! All signed resources remain in place. Consumers can stream or read verified ranges.

use std::{
    fs::{File, Metadata},
    io::{self, Read, Seek, SeekFrom, Write},
    path::Path,
};

use ed25519_dalek::VerifyingKey;
use sha2::{Digest, Sha256};
#[cfg(any(test, unix))]
use zip::CompressionMethod;
use zip::ZipArchive;

use super::{
    MAX_MANIFEST, OciLimits, VerifiedOciPackage, authenticate, image, invalid, open_zip,
    read_metadata, require, stage_file,
};
use crate::{PackError, PackageFileEntry, RuntimePackageManifest};

/// Independent budgets for the whole ZIP, expanded layers, on-disk code and resources.
#[derive(Clone, Copy, Debug)]
pub struct ResourceLimits {
    pub oci: OciLimits,
    pub staging_bytes: u64,
    pub resource_bytes: u64,
}

/// The private image staging directory contains no deferred resource files.
pub struct LocalPackage {
    package: VerifiedOciPackage,
    archive: ZipArchive<File>,
    source: File,
    stamp: Metadata,
}

fn check_file(file: &File, stamp: &Metadata) -> Result<(), PackError> {
    let md = file.metadata()?;
    require(
        md.is_file()
            && md.permissions().readonly()
            && md.len() == stamp.len()
            && md.modified()? == stamp.modified()?,
        "local archive must be a stable read-only regular file",
    )?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        require(
            md.dev() == stamp.dev()
                && md.ino() == stamp.ino()
                && md.ctime() == stamp.ctime()
                && md.ctime_nsec() == stamp.ctime_nsec()
                && md.nlink() == 1,
            "local archive inode changed or aliased",
        )?;
        use rustix::fs::{OFlags, fcntl_getfl};
        let flags = fcntl_getfl(file).map_err(io::Error::from)?;
        require(
            flags & OFlags::ACCMODE == OFlags::RDONLY,
            "local archive requires a read-only descriptor",
        )?;
    }
    Ok(())
}

/// A byte range of a signed, stored resource in a fully verified archive.
/// Keeps the original inode open. No path, ZIP metadata or access to adjacent
/// contents is exposed to consumers such as a read-only filesystem.
#[cfg(unix)]
pub struct ResourceView {
    file: File,
    stamp: Metadata,
    offset: u64,
    size: u64,
}
#[cfg(unix)]
impl ResourceView {
    pub fn len(&self) -> u64 {
        self.size
    }
    pub fn is_empty(&self) -> bool {
        self.size == 0
    }

    /// Reject modification, including replacement or chmod, even on short reads.
    pub fn read_at(&self, out: &mut [u8], offset: u64) -> Result<usize, PackError> {
        use std::os::unix::fs::FileExt;
        check_file(&self.file, &self.stamp)?;
        let remaining = self.size.saturating_sub(offset);
        let n = usize::try_from(remaining.min(out.len() as u64))
            .map_err(|_| invalid("resource range overflow"))?;
        if n == 0 {
            return Ok(0);
        }
        let start = self
            .offset
            .checked_add(offset)
            .ok_or_else(|| invalid("resource range overflow"))?;
        self.file.read_exact_at(&mut out[..n], start)?;
        check_file(&self.file, &self.stamp)?;
        Ok(n)
    }
}

/// Release clean source pages progressively, including on early cancellation.
/// Failure is only a cache performance issue. No host-wide cache is changed.
struct ResourceReader<'a, R> {
    input: R,
    source: &'a File,
    offset: u64,
    digest: Sha256,
    size: u64,
    released: u64,
}

impl<'a, R: Read> ResourceReader<'a, R> {
    fn new(input: R, source: &'a File, offset: u64) -> Self {
        Self {
            input,
            source,
            offset,
            digest: Sha256::new(),
            size: 0,
            released: 0,
        }
    }

    fn finish(mut self, entry: &PackageFileEntry) -> Result<(), PackError> {
        // A callback that returns after exactly size bytes must still pass
        // the ZIP reader's final CRC check. Do not drain a short consumer.
        if self.size != entry.size
            || self.read(&mut [0])? != 0
            || !hex::encode(self.digest.clone().finalize()).eq_ignore_ascii_case(&entry.sha256)
        {
            return Err(PackError::ResourceHashMismatch {
                path: entry.path.clone(),
            });
        }
        Ok(())
    }
}

impl<R> ResourceReader<'_, R> {
    fn evict(&mut self) {
        #[cfg(target_os = "linux")]
        if let Some(len) = std::num::NonZeroU64::new(self.size - self.released) {
            use rustix::fs::{Advice, fadvise};
            let _ = fadvise(
                self.source,
                self.offset + self.released,
                Some(len),
                Advice::DontNeed,
            );
        }
        #[cfg(not(target_os = "linux"))]
        let _ = (self.source, self.offset);
        self.released = self.size;
    }
}

impl<R> Drop for ResourceReader<'_, R> {
    fn drop(&mut self) {
        self.evict();
    }
}

impl<R: Read> Read for ResourceReader<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.input.read(buf)?;
        self.digest.update(&buf[..n]);
        self.size = self
            .size
            .checked_add(n as u64)
            .ok_or_else(|| io::Error::other("resource size overflow"))?;
        if self.size - self.released >= 32 << 20 {
            self.evict();
        }
        Ok(n)
    }
}

impl LocalPackage {
    /// Authenticate the exact assigned bytes and retain the original descriptor.
    /// The caller opens the file under a trusted spool root and provides a private
    /// staging parent. No untrusted path is reopened. Check revocation in `check`.
    pub fn verify(
        mut source: File,
        key: &VerifyingKey,
        expected_digest: [u8; 32],
        limits: ResourceLimits,
        private_parent: &Path,
        mut check: impl FnMut() -> io::Result<()>,
    ) -> Result<Self, PackError> {
        check()?;
        let oci = limits.oci.capped();
        let stamp = source.metadata()?;
        check_file(&source, &stamp)?;
        require(
            (1..=oci.archive_bytes).contains(&stamp.len()),
            "local archive exceeds byte limit",
        )?;
        let mut archive = open_zip(source.try_clone()?)?;
        let metadata = read_metadata(&mut archive)?;
        let verified = authenticate(&mut archive, metadata, key)?;
        let RuntimePackageManifest::V2(package) = &verified.manifest;
        let mut resources = limits.resource_bytes;
        let mut staging_bytes = limits.staging_bytes;
        enum Contents<'a> {
            Authenticated(&'a [u8]),
            Payload(&'a PackageFileEntry),
        }
        let mut entries = Vec::with_capacity(archive.len());
        for (path, bytes) in [
            ("manifest.toml", &verified.manifest_raw),
            ("manifest.sig", &verified.sig_raw),
        ] {
            let file = archive.by_name(path)?;
            require(
                file.size() == bytes.len() as u64 && bytes.len() <= MAX_MANIFEST,
                "inconsistent signed metadata length",
            )?;
            let start = file
                .data_start()
                .ok_or_else(|| invalid("invalid ZIP metadata offset"))?;
            entries.push((start, Contents::Authenticated(bytes)));
        }
        for entry in &package.files {
            let file = archive.by_name(&entry.path)?;
            let remaining = if entry.role == "resource" {
                &mut resources
            } else {
                &mut staging_bytes
            };
            *remaining = remaining
                .checked_sub(entry.size)
                .ok_or_else(|| invalid("local payload budget exceeded"))?;
            let start = file
                .data_start()
                .ok_or_else(|| invalid("missing ZIP data start"))?;
            entries.push((start, Contents::Payload(entry)));
        }
        entries.sort_unstable_by_key(|pair| pair.0);
        check_file(&source, &stamp)?;
        let mut builder = tempfile::Builder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            builder.permissions(std::fs::Permissions::from_mode(0o700));
        }
        let staging = builder.tempdir_in(private_parent)?;
        // STORE bytes are identical on disk and in each entry stream. Hash gaps
        // (headers and directory) and entries in physical
        // order, computing both digests in one pass over the large payloads.
        let mut hash = Sha256::new();
        let mut cursor = 0;
        let mut buf = vec![0; 1024 * 1024];
        for (start, contents) in entries {
            check()?;
            hash_gap(&mut source, cursor, start, &mut hash, &mut buf, &mut check)?;
            let entry = match contents {
                Contents::Payload(entry) => entry,
                Contents::Authenticated(expected) => {
                    // Bind the exact signed bytes to the assigned outer hash even
                    // on a filesystem with coarse modification timestamps.
                    let raw = &mut buf[..expected.len()];
                    source.read_exact(raw)?;
                    require(
                        raw == expected,
                        "signed OCI metadata changed during verification",
                    )?;
                    hash.update(raw);
                    cursor = start
                        .checked_add(expected.len() as u64)
                        .ok_or_else(|| invalid("metadata range overflow"))?;
                    continue;
                }
            };
            let file = archive.by_name(&entry.path)?;
            let mut reader = ResourceReader::new(file, &source, start);
            let mut output = if entry.role == "resource" {
                None
            } else {
                Some(stage_file(staging.path(), &entry.path)?)
            };
            loop {
                check()?;
                let n = reader.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                hash.update(&buf[..n]);
                if let Some(file) = &mut output {
                    file.write_all(&buf[..n])?;
                }
            }
            reader.finish(entry)?;
            cursor = start
                .checked_add(entry.size)
                .ok_or_else(|| invalid("ZIP range overflow"))?;
        }
        hash_gap(
            &mut source,
            cursor,
            stamp.len(),
            &mut hash,
            &mut buf,
            &mut check,
        )?;
        require(
            <[u8; 32]>::from(hash.finalize()) == expected_digest,
            "unexpected local archive SHA-256",
        )?;
        check_file(&source, &stamp)?;
        check()?;
        let layout = image::verify(package, staging.path(), oci.unpacked_layer_bytes)?;
        check()?;
        check_file(&source, &stamp)?;
        Ok(Self {
            package: VerifiedOciPackage {
                verified,
                staging,
                layout,
                digest: expected_digest,
                unpacked_limit: oci.unpacked_layer_bytes,
            },
            archive,
            source,
            stamp,
        })
    }

    /// Only code and non-resource metadata were materialized in the private snapshot.
    pub fn package(&self) -> &VerifiedOciPackage {
        &self.package
    }

    /// Authorize random reads of an exact, already authenticated resource.
    /// This is available only on stable read-only, unaliased Unix files.
    #[cfg(unix)]
    pub fn resource_view(&mut self, path: &str) -> Result<ResourceView, PackError> {
        check_file(&self.source, &self.stamp)?;
        let entry = self
            .package
            .manifest()
            .files
            .iter()
            .find(|e| e.role == "resource" && e.path == path)
            .ok_or_else(|| invalid("undeclared OCI resource"))?;
        let file = self.archive.by_name(&entry.path)?;
        let offset = file
            .data_start()
            .ok_or_else(|| invalid("missing resource data"))?;
        require(
            file.compression() == CompressionMethod::Stored
                && file.size() == entry.size
                && file.compressed_size() == entry.size
                && file.name_raw() == entry.path.as_bytes()
                && offset
                    .checked_add(entry.size)
                    .is_some_and(|n| n <= self.stamp.len()),
            "invalid resource view",
        )?;
        let fd = self.source.try_clone()?;
        check_file(&fd, &self.stamp)?;
        Ok(ResourceView {
            file: fd,
            stamp: self.stamp.clone(),
            offset,
            size: entry.size,
        })
    }

    /// Copy exactly one signed resource to a private, unpublished sink. The
    /// receiver must discard its staging on error and must not publish anything
    /// until this method succeeds for the complete approved inventory.
    pub fn stream_resource(
        &mut self,
        path: &str,
        consume: impl FnOnce(u64, &mut dyn Read) -> io::Result<()>,
    ) -> Result<(), PackError> {
        check_file(&self.source, &self.stamp)?;
        let entry = self
            .package
            .manifest()
            .files
            .iter()
            .find(|e| e.path == path && e.role == "resource")
            .ok_or_else(|| invalid("undeclared OCI resource"))?;
        let file = self.archive.by_name(path)?;
        let start = file
            .data_start()
            .ok_or_else(|| invalid("invalid resource offset"))?;
        let mut reader = ResourceReader::new(file, &self.source, start);
        consume(entry.size, &mut reader)?;
        reader.finish(entry)?;
        check_file(&self.source, &self.stamp)
    }

    /// Bounded convenience for small signed resources such as an inventory.
    pub fn resource_metadata(&mut self, path: &str) -> Result<Vec<u8>, PackError> {
        let mut data = Vec::new();
        self.stream_resource(path, |size, reader| {
            if size > MAX_MANIFEST as u64 {
                return Err(io::Error::other("resource exceeds 1 MiB"));
            }
            reader.take(size + 1).read_to_end(&mut data)?;
            Ok(())
        })?;
        Ok(data)
    }
}

fn hash_gap(
    source: &mut File,
    offset: u64,
    end: u64,
    hash: &mut Sha256,
    buf: &mut [u8],
    check: &mut impl FnMut() -> io::Result<()>,
) -> Result<(), PackError> {
    let mut left = end
        .checked_sub(offset)
        .ok_or_else(|| invalid("overlapping ZIP data"))?;
    source.seek(SeekFrom::Start(offset))?;
    while left > 0 {
        check()?;
        let n = left.min(buf.len() as u64) as usize;
        source.read_exact(&mut buf[..n])?;
        hash.update(&buf[..n]);
        left -= n as u64;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::super::{OciArchive, pack_oci_package, tests::image_fixture};
    use super::*;
    use ed25519_dalek::SigningKey;
    use std::{fs, io::Cursor};
    use tempfile::TempDir;
    use zip::{ZipWriter, write::SimpleFileOptions};

    const INDEX: &str = "resources/index";
    const SHARD: &str = "resources/shard";

    struct Fixture {
        dir: TempDir,
        key: VerifyingKey,
        digest: [u8; 32],
        limits: ResourceLimits,
    }

    impl Fixture {
        fn new() -> Self {
            let source = tempfile::tempdir().unwrap();
            let key = SigningKey::from_bytes(&[42; 32]);
            let diff = format!("sha256:{}", hex::encode(Sha256::digest([0; 1024])));
            let mut manifest = image_fixture(source.path(), diff);
            let code = fs::metadata(source.path().join(&manifest.workload.entry))
                .unwrap()
                .len();
            let mut limits = ResourceLimits {
                oci: OciLimits::default(),
                staging_bytes: code,
                resource_bytes: MAX_MANIFEST as u64 + 3,
            };
            fs::create_dir(source.path().join("resources")).unwrap();
            for (path, payload) in [(INDEX, b"ok".to_vec()), (SHARD, vec![1; MAX_MANIFEST + 1])] {
                fs::write(source.path().join(path), payload).unwrap();
                manifest.files.push(PackageFileEntry {
                    path: path.into(),
                    role: "resource".into(),
                    media_type: "application/octet-stream".into(),
                    size: 0,
                    sha256: "00".repeat(32),
                });
            }
            let bytes = pack_oci_package(
                manifest,
                source.path(),
                &key,
                Cursor::new(Vec::new()),
                limits.oci,
            )
            .unwrap()
            .into_inner();
            let dir = tempfile::tempdir().unwrap();
            fs::create_dir(dir.path().join("stage")).unwrap();
            limits.oci.archive_bytes = bytes.len() as u64;
            let mut value = Self {
                dir,
                key: key.verifying_key(),
                digest: [0; 32],
                limits,
            };
            value.replace(&bytes);
            value
        }

        fn path(&self) -> std::path::PathBuf {
            self.dir.path().join("test.actr")
        }
        fn replace(&mut self, bytes: &[u8]) {
            let path = self.path();
            if path.exists() {
                fs::remove_file(&path).unwrap();
            }
            fs::write(&path, bytes).unwrap();
            let mut perms = fs::metadata(&path).unwrap().permissions();
            perms.set_readonly(true);
            fs::set_permissions(&path, perms).unwrap();
            self.digest = Sha256::digest(bytes).into();
            self.limits.oci.archive_bytes = bytes.len() as u64;
        }
        fn verify(&self) -> Result<LocalPackage, PackError> {
            LocalPackage::verify(
                File::open(self.path())?,
                &self.key,
                self.digest,
                self.limits,
                &self.dir.path().join("stage"),
                || Ok(()),
            )
        }
        fn no_snapshot(&self) {
            assert_eq!(
                fs::read_dir(self.dir.path().join("stage")).unwrap().count(),
                0
            );
        }
    }

    #[test]
    fn ordinary_verification_does_not_duplicate_large_resources() {
        let f = Fixture::new();
        let package = OciArchive::snapshot(File::open(f.path()).unwrap(), f.limits.oci)
            .unwrap()
            .verify(&f.key, None)
            .unwrap();
        assert!(!package.staging.path().join(SHARD).exists());
        assert!(package.read_metadata(SHARD).is_err());
        assert_eq!(package.read_metadata(INDEX).unwrap(), b"ok");
        assert_eq!(package.archive_digest(), f.digest);
    }

    #[test]
    fn stages_only_code_and_streams_exact_resources() {
        let f = Fixture::new();
        let mut p = f.verify().unwrap();
        assert_eq!(p.package().archive_digest(), f.digest);
        assert_eq!(p.package().verification().sig_raw.len(), 64);
        assert!(
            p.package()
                .staging
                .path()
                .join("bin/echo.oci.tar")
                .is_file()
        );
        assert!(!p.package().staging.path().join("resources").exists());
        let output = f.dir.path().join("image");
        p.package().extract_image_layout(&output).unwrap();
        assert!(output.join("index.json").is_file());
        assert_eq!(p.resource_metadata(INDEX).unwrap(), b"ok");
        assert!(p.resource_metadata(SHARD).is_err());
        assert!(
            p.stream_resource("bin/echo.oci.tar", |_, _| panic!())
                .is_err()
        );
        assert!(
            p.stream_resource("resources/extra", |_, _| panic!())
                .is_err()
        );
        assert!(
            p.stream_resource(SHARD, |_, s| s.read_exact(&mut [0; 1]))
                .is_err()
        );
        assert!(
            p.stream_resource(SHARD, |_, _| Err(io::Error::other("cancelled")))
                .is_err()
        );
        p.stream_resource(SHARD, |n, reader| {
            assert_eq!(n, MAX_MANIFEST as u64 + 1);
            assert_eq!(io::copy(reader, &mut io::sink())?, n);
            Ok(())
        })
        .unwrap();
        drop(p);
        f.no_snapshot();
    }

    #[cfg(unix)]
    #[test]
    fn only_verified_resources_support_bounded_random_access() {
        let fixture = Fixture::new();
        let mut package = fixture.verify().unwrap();
        assert!(package.resource_view("bin/echo.oci.tar").is_err());
        assert!(
            package
                .resource_view("resources/../../bin/echo.oci.tar")
                .is_err()
        );
        let view = package.resource_view(INDEX).unwrap();
        assert_eq!(view.len(), 2);
        assert!(!view.is_empty());
        let mut dst = [0xff; 4];
        drop(package);
        assert_eq!(view.read_at(&mut dst, 1).unwrap(), 1);
        assert_eq!(dst, [b'k', 0xff, 0xff, 0xff]);
        assert_eq!(view.read_at(&mut dst, 2).unwrap(), 0);
        assert_eq!(view.read_at(&mut dst, u64::MAX).unwrap(), 0);
        assert_eq!(view.read_at(&mut dst, 0).unwrap(), 2);
        assert_eq!(&dst[..2], b"ok");
        fs::hard_link(fixture.path(), fixture.dir.path().join("alias")).unwrap();
        assert!(view.read_at(&mut dst, 0).is_err());
    }

    #[test]
    fn separate_limits_signature_assignment_and_cancellation() {
        let mut f = Fixture::new();
        let original = f.limits;
        for change in [
            |l: &mut ResourceLimits| l.resource_bytes -= 1,
            |l: &mut ResourceLimits| l.staging_bytes -= 1,
            |l: &mut ResourceLimits| l.oci.archive_bytes -= 1,
            |l: &mut ResourceLimits| l.oci.unpacked_layer_bytes = 1023,
        ] {
            change(&mut f.limits);
            assert!(f.verify().is_err());
            f.limits = original;
            f.no_snapshot();
        }
        let mut calls = 0;
        let cancelled = LocalPackage::verify(
            File::open(f.path()).unwrap(),
            &f.key,
            f.digest,
            f.limits,
            &f.dir.path().join("stage"),
            || {
                calls += 1;
                if calls >= 6 {
                    Err(io::Error::other("expired"))
                } else {
                    Ok(())
                }
            },
        );
        assert!(cancelled.is_err());
        assert_eq!(calls, 6);
        f.no_snapshot();
        f.digest[0] ^= 1;
        assert!(f.verify().is_err());
        f.digest[0] ^= 1;
        f.key = SigningKey::from_bytes(&[23; 32]).verifying_key();
        assert!(matches!(
            f.verify(),
            Err(PackError::SignatureVerificationFailed(_))
        ));
        f.no_snapshot();
    }

    #[cfg(unix)]
    #[test]
    fn changed_inode_or_in_place_mutation_prevents_delivery() {
        use std::os::unix::fs::PermissionsExt;
        let f = Fixture::new();
        let path = f.path();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(f.verify().is_err());
        let prior_writer = File::options().read(true).write(true).open(&path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o400)).unwrap();
        assert!(
            LocalPackage::verify(
                prior_writer.try_clone().unwrap(),
                &f.key,
                f.digest,
                f.limits,
                &f.dir.path().join("stage"),
                || Ok(())
            )
            .is_err()
        );
        let mut p = f.verify().unwrap();
        assert!(
            p.stream_resource(INDEX, |_, r| {
                io::copy(r, &mut io::sink())?;
                prior_writer.set_len(4)
            })
            .is_err()
        );
        assert!(
            p.stream_resource(SHARD, |_, _| panic!("read changed source"))
                .is_err()
        );
        drop(p);
        f.no_snapshot();
    }

    #[test]
    fn accepts_zip64_store_and_rejects_resource_mismatch_even_with_the_correct_outer_hash() {
        let mut f = Fixture::new();
        let mut src = open_zip(File::open(f.path()).unwrap()).unwrap();
        for wrong in [false, true] {
            let mut writer = ZipWriter::new(Cursor::new(Vec::new()));
            let stored = SimpleFileOptions::default()
                .compression_method(CompressionMethod::Stored)
                .large_file(true);
            for i in (0..src.len()).rev() {
                let mut file = src.by_index(i).unwrap();
                let name = file.name().unwrap().into_owned();
                writer.start_file(&name, stored).unwrap();
                if wrong && name == INDEX {
                    writer.write_all(b"no").unwrap();
                } else {
                    io::copy(&mut file, &mut writer).unwrap();
                }
            }
            f.replace(&writer.finish().unwrap().into_inner());
            if wrong {
                assert!(matches!(
                    f.verify(),
                    Err(PackError::ResourceHashMismatch { .. })
                ));
            } else {
                assert_eq!(f.verify().unwrap().resource_metadata(INDEX).unwrap(), b"ok");
            }
            f.no_snapshot();
        }
    }

    #[test]
    fn refuses_different_local_names_and_duplicate_directory_names() {
        let mut f = Fixture::new();
        let original = fs::read(f.path()).unwrap();
        let indexes: Vec<_> = original
            .windows(SHARD.len())
            .enumerate()
            .filter_map(|(i, s)| (s == SHARD.as_bytes()).then_some(i))
            .collect();
        assert_eq!(indexes.len(), 3);
        for i in indexes[1..].iter().copied() {
            let mut bytes = original.clone();
            bytes[i..i + INDEX.len()].copy_from_slice(INDEX.as_bytes());
            f.replace(&bytes);
            assert!(
                OciArchive::snapshot(bytes.as_slice(), f.limits.oci)
                    .and_then(|snapshot| snapshot.verify(&f.key, None))
                    .is_err()
            );
            assert!(f.verify().is_err());
            f.no_snapshot();
        }
    }

    #[cfg(unix)]
    #[test]
    fn large_file_offsets_survive_directory_preflight() {
        // Only inspect the directory. This fixture is sparse, has no trusted
        // signature and makes no claim about a full-size checksum run.
        let size = (1u64 << 32) + 1;
        let mut file = tempfile::tempfile().unwrap();
        let mut local = [0u8; 30];
        local[..4].copy_from_slice(b"PK\x03\x04");
        local[4] = 45;
        local[18..26].fill(255);
        local[26] = 1;
        local[28] = 20;
        let mut extra = [0u8; 20];
        extra[0] = 1;
        extra[2] = 16;
        extra[4..12].copy_from_slice(&size.to_le_bytes());
        extra[12..20].copy_from_slice(&size.to_le_bytes());
        file.write_all(&local).unwrap();
        file.write_all(b"x").unwrap();
        file.write_all(&extra).unwrap();
        let offset = file.seek(SeekFrom::Current(size as i64)).unwrap();
        let mut directory = [0u8; 46];
        directory[..4].copy_from_slice(b"PK\x01\x02");
        directory[4] = 45;
        directory[6..32].copy_from_slice(&local[4..30]);
        file.write_all(&directory).unwrap();
        file.write_all(b"x").unwrap();
        file.write_all(&extra).unwrap();
        let end = file.stream_position().unwrap();
        let length = end - offset;
        let mut eocd = [0u8; 56];
        eocd[..4].copy_from_slice(b"PK\x06\x06");
        eocd[4] = 44;
        eocd[12] = 45;
        eocd[14] = 45;
        eocd[24] = 1;
        eocd[32] = 1;
        eocd[40..48].copy_from_slice(&length.to_le_bytes());
        eocd[48..56].copy_from_slice(&offset.to_le_bytes());
        file.write_all(&eocd).unwrap();
        let mut locator = [0u8; 20];
        locator[..4].copy_from_slice(b"PK\x06\x07");
        locator[8..16].copy_from_slice(&end.to_le_bytes());
        locator[16] = 1;
        file.write_all(&locator).unwrap();
        let mut footer = [0u8; 22];
        footer[..4].copy_from_slice(b"PK\x05\x06");
        footer[8] = 1;
        footer[10] = 1;
        footer[12..16].copy_from_slice(&(length as u32).to_le_bytes());
        footer[16..20].fill(255);
        file.write_all(&footer).unwrap();
        let mut archive = open_zip(file).unwrap();
        archive.validate_header_consistency().unwrap();
        assert_eq!(archive.central_directory_start(), offset);
        assert_eq!(archive.by_name("x").unwrap().size(), size);
    }
}
