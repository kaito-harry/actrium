//! Publish signed packages using the operator's existing SSH access.
//!
//! The transfer protocol is private to the CLI: it checks which authenticated
//! content-addressed segments are already present and sends only missing ones.

use std::collections::BTreeSet;
use std::fs::File;
use std::io::{self, BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::path::PathBuf;
use std::process::{Command, Stdio};

use actr_pack::oci::{
    OCI_PROFILE, OciArchive, OciLimits,
    delta::{Index, MAX_ARCHIVE_BYTES, MAX_INDEX_BYTES, Segment, Store, copy_verified},
    read_open_file_manifest,
};
use anyhow::{Context, Result, bail, ensure};
use clap::Args as ClapArgs;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use url::{Host, Url};

use super::{load_verifying_key, load_verifying_key_from_dev_key, resolve_key_path};
use crate::core::CommandResult;

const NON_OCI_LIMIT: u64 = 64 * 1024 * 1024;
const MAX_REQUEST_BYTES: u64 = MAX_INDEX_BYTES + 16 * 1024;
const MAX_REPLY_BYTES: u64 = 64 * 1024;

#[derive(ClapArgs, Debug)]
pub struct Args {
    /// Signed .actr archive to publish.
    #[arg(
        long,
        value_name = "FILE",
        required_unless_present = "internal_receive",
        conflicts_with = "internal_receive"
    )]
    package: Option<PathBuf>,
    /// SSH destination and absolute package-store directory.
    #[arg(
        long,
        value_name = "SSH_URL",
        required_unless_present = "internal_receive",
        conflicts_with = "internal_receive"
    )]
    to: Option<String>,
    /// Publisher public key (defaults to the configured Publisher keychain).
    #[arg(long, value_name = "FILE", conflicts_with = "internal_receive")]
    pub(super) pubkey: Option<PathBuf>,
    /// Private receiver invoked by the publisher over authenticated SSH.
    #[arg(long, hide = true)]
    pub(super) internal_receive: bool,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    version: u8,
    store: String,
    public_key: [u8; 32],
    index: Index,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Needed {
    segments: Vec<usize>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Receipt {
    sha256: String,
    archive_bytes: u64,
    transferred_bytes: u64,
}

struct Target {
    host: String,
    user: Option<String>,
    port: Option<u16>,
    store: String,
}

impl Target {
    fn parse(value: &str) -> Result<Self> {
        let url = Url::parse(value).context("invalid package server SSH URL")?;
        ensure!(url.scheme() == "ssh", "package destination must use ssh://");
        ensure!(
            url.password().is_none() && url.query().is_none() && url.fragment().is_none(),
            "package destination must not contain a password, query, or fragment"
        );
        let host = match url.host().context("package destination has no host")? {
            Host::Domain(name) => name.to_owned(),
            Host::Ipv4(ip) => ip.to_string(),
            Host::Ipv6(ip) => ip.to_string(),
        };
        ensure!(!host.starts_with('-'), "invalid SSH host");
        let user = if url.username().is_empty() {
            None
        } else {
            let user = url.username();
            ensure!(
                user.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.')),
                "invalid SSH username"
            );
            Some(user.to_owned())
        };
        let store = decode_path(url.path())?;
        validate_store(&store)?;
        Ok(Self {
            host,
            user,
            port: url.port(),
            store,
        })
    }
}

fn decode_path(path: &str) -> Result<String> {
    let input = path.as_bytes();
    let mut decoded = Vec::with_capacity(input.len());
    let mut i = 0;
    while i < input.len() {
        if input[i] == b'%' {
            ensure!(i + 2 < input.len(), "invalid escape in package store path");
            let hex = std::str::from_utf8(&input[i + 1..i + 3])?;
            decoded
                .push(u8::from_str_radix(hex, 16).context("invalid escape in package store path")?);
            i += 3;
        } else {
            decoded.push(input[i]);
            i += 1;
        }
    }
    String::from_utf8(decoded).context("package store path is not UTF-8")
}

fn validate_store(store: &str) -> Result<()> {
    ensure!(
        store.len() <= 4096 && !store.chars().any(char::is_control),
        "invalid package store path"
    );
    ensure!(
        store.starts_with('/')
            && store != "/"
            && !store.contains('\\')
            && !store.split('/').any(|part| part == ".."),
        "package store must be an absolute directory path"
    );
    Ok(())
}

#[cfg(test)]
#[path = "publish_tests.rs"]
mod tests;

pub(super) fn execute(args: &Args, config_keychain: Option<&str>) -> Result<CommandResult> {
    if args.internal_receive {
        receive(
            &mut BufReader::new(io::stdin().lock()),
            &mut io::stdout().lock(),
        )?;
        return Ok(CommandResult::Success(String::new()));
    }
    let package = args.package.as_deref().context("missing package")?;
    let target = Target::parse(args.to.as_deref().context("missing destination")?)?;
    let public_key = if let Some(path) = &args.pubkey {
        load_verifying_key(path)?
    } else {
        let path = resolve_key_path(None, config_keychain)?;
        load_verifying_key_from_dev_key(&path)?
    };
    let mut package = File::open(package).context("could not open package")?;
    ensure!(
        package.metadata()?.is_file(),
        "package must be a regular file"
    );
    let index = index_package(&mut package)?;
    let request = Request {
        version: 1,
        store: target.store,
        public_key: public_key.to_bytes(),
        index,
    };

    let mut ssh = Command::new("ssh");
    ssh.arg("-T");
    if let Some(port) = target.port {
        ssh.arg("-p").arg(port.to_string());
    }
    if let Some(user) = target.user {
        ssh.arg("-l").arg(user);
    }
    // Nothing from the URL is interpolated into the remote shell command.
    ssh.arg("--")
        .arg(target.host)
        .args([
            "env",
            "RUST_LOG=off",
            "actr",
            "pkg",
            "publish",
            "--internal-receive",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit());
    let mut child = ssh.spawn().context("could not start SSH")?;
    let mut input = child.stdin.take().context("could not open SSH input")?;
    let mut output = BufReader::new(child.stdout.take().context("could not open SSH output")?);
    let result = send(&mut package, &request, &mut output, &mut input);
    drop(input);
    let status = child.wait().context("could not wait for SSH")?;
    if !status.success() {
        if let Err(error) = result {
            return Err(error.context(format!("package server exited with {status}")));
        }
        bail!("package server exited with {status}");
    }
    let receipt = result?;
    Ok(CommandResult::Success(serde_json::to_string(&receipt)?))
}

fn index_package(file: &mut File) -> Result<Index> {
    let is_oci = matches!(read_open_file_manifest(file),
        Ok(actr_pack::RuntimePackageManifest::V2(manifest)) if manifest.workload.profile == OCI_PROFILE);
    file.rewind()?;
    if is_oci {
        return Ok(Index::from_oci(file)?);
    }
    let size = file.metadata()?.len();
    ensure!(
        (1..=NON_OCI_LIMIT).contains(&size),
        "non-OCI package exceeds the 64 MiB limit"
    );
    let mut reader = file.take(size);
    let mut hash = Sha256::new();
    let mut buffer = [0; 64 * 1024];
    loop {
        let n = reader.read(&mut buffer)?;
        if n == 0 {
            break;
        }
        hash.update(&buffer[..n]);
    }
    ensure!(
        reader.limit() == 0,
        "package changed while preparing the upload"
    );
    let digest = hex::encode(hash.finalize());
    Ok(Index {
        version: 1,
        archive_sha256: digest.clone(),
        archive_size: size,
        segments: vec![Segment {
            offset: 0,
            length: size,
            sha256: digest,
        }],
    })
}

fn write_message<T: Serialize>(writer: &mut impl Write, value: &T, limit: u64) -> Result<()> {
    let bytes = serde_json::to_vec(value)?;
    ensure!(
        (bytes.len() as u64) < limit,
        "package transfer message is too large"
    );
    writer.write_all(&bytes)?;
    writer.write_all(b"\n")?;
    writer.flush()?;
    Ok(())
}

fn read_message<T: for<'de> Deserialize<'de>>(reader: &mut impl BufRead, limit: u64) -> Result<T> {
    let mut bytes = Vec::new();
    let count = reader.take(limit + 1).read_until(b'\n', &mut bytes)?;
    ensure!(
        count != 0 && count as u64 <= limit && bytes.last() == Some(&b'\n'),
        "invalid or oversized package transfer message"
    );
    Ok(serde_json::from_slice(&bytes)?)
}

fn send(
    file: &mut File,
    request: &Request,
    reader: &mut impl BufRead,
    writer: &mut impl Write,
) -> Result<Receipt> {
    write_message(writer, request, MAX_REQUEST_BYTES)?;
    let needed: Needed =
        read_message(reader, MAX_REPLY_BYTES).context("could not read package server response")?;
    let mut seen = BTreeSet::new();
    let mut transferred = 0_u64;
    for index in needed.segments {
        ensure!(
            seen.insert(index),
            "package server requested the same segment twice"
        );
        let segment = request
            .index
            .segments
            .get(index)
            .context("package server requested an unknown segment")?;
        file.seek(SeekFrom::Start(segment.offset))?;
        let copied = io::copy(&mut (&mut *file).take(segment.length), writer)?;
        ensure!(copied == segment.length, "package changed during upload");
        transferred += copied;
    }
    writer.flush()?;
    let receipt: Receipt = read_message(reader, MAX_REPLY_BYTES)
        .context("package server did not confirm publication")?;
    ensure!(
        receipt.sha256 == request.index.archive_sha256
            && receipt.archive_bytes == request.index.archive_size
            && receipt.transferred_bytes == transferred,
        "package server returned an invalid receipt"
    );
    Ok(receipt)
}

fn receive(reader: &mut impl BufRead, writer: &mut impl Write) -> Result<()> {
    let request: Request = read_message(reader, MAX_REQUEST_BYTES)?;
    ensure!(request.version == 1, "unsupported package transfer version");
    validate_store(&request.store)?;
    let index = request.index;
    index.validate(&index.archive_sha256)?;
    ensure!(
        serde_json::to_vec(&index)?.len() as u64 <= MAX_INDEX_BYTES,
        "package index is too large"
    );
    let key = ed25519_dalek::VerifyingKey::from_bytes(&request.public_key)?;
    let store = Store::new(request.store);
    let mut needed = Vec::new();
    let mut missing_digests = BTreeSet::new();
    for (i, segment) in index.segments.iter().enumerate() {
        if store
            .open_blob(segment)
            .and_then(|file| copy_verified(segment, file, io::sink()))
            .is_err()
            && missing_digests.insert(segment.sha256.clone())
        {
            needed.push(i);
        }
    }
    write_message(
        writer,
        &Needed {
            segments: needed.clone(),
        },
        MAX_REPLY_BYTES,
    )?;
    let mut transferred = 0_u64;
    for i in needed {
        let segment = &index.segments[i];
        store.cache_segment(segment, (&mut *reader).take(segment.length))?;
        transferred += segment.length;
    }
    let mut archive = tempfile::tempfile()?;
    store.assemble(&index, &mut archive)?;
    archive.rewind()?;
    verify(&mut archive, &key, &index)?;
    store.publish(&index)?;
    write_message(
        writer,
        &Receipt {
            sha256: index.archive_sha256,
            archive_bytes: index.archive_size,
            transferred_bytes: transferred,
        },
        MAX_REPLY_BYTES,
    )
}

fn verify(file: &mut File, key: &ed25519_dalek::VerifyingKey, index: &Index) -> Result<()> {
    let is_oci = matches!(read_open_file_manifest(file),
        Ok(actr_pack::RuntimePackageManifest::V2(manifest)) if manifest.workload.profile == OCI_PROFILE);
    file.rewind()?;
    if is_oci {
        let limits = OciLimits {
            archive_bytes: MAX_ARCHIVE_BYTES,
            ..OciLimits::default()
        };
        let verified = OciArchive::snapshot(file, limits)?.verify(key, None)?;
        ensure!(
            hex::encode(verified.archive_digest()) == index.archive_sha256,
            "package digest changed during verification"
        );
    } else {
        ensure!(
            index.archive_size <= NON_OCI_LIMIT,
            "non-OCI package exceeds the 64 MiB limit"
        );
        let mut bytes = Vec::new();
        file.take(NON_OCI_LIMIT + 1).read_to_end(&mut bytes)?;
        ensure!(
            bytes.len() as u64 == index.archive_size,
            "package size changed during verification"
        );
        let verified =
            actr_pack::verify_runtime_package_bounded(&bytes, key, NON_OCI_LIMIT as usize)?;
        if let actr_pack::RuntimePackageManifest::V2(manifest) = verified.manifest {
            manifest.validate_workload_payload(&bytes)?;
        }
    }
    Ok(())
}
