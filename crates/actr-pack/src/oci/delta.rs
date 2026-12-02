//! A transport index for the exact bytes of a signed OCI archive.

use std::fs::{self, File};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::PathBuf;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::{OCI_PROFILE, archive, invalid, layout, require};
use crate::{PackError, RuntimePackageManifest};

pub const MAX_INDEX_BYTES: u64 = 1024 * 1024;
pub const MAX_SEGMENTS: usize = 4096;
pub const MAX_ARCHIVE_BYTES: u64 = 1024 * 1024 * 1024;

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Segment {
    pub offset: u64,
    pub length: u64,
    pub sha256: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Index {
    pub version: u8,
    pub archive_sha256: String,
    pub archive_size: u64,
    pub segments: Vec<Segment>,
}

pub fn valid_digest(digest: &str) -> bool {
    digest.len() == 64
        && digest
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

impl Index {
    pub fn parse(bytes: &[u8], expected: &str) -> Result<Self, PackError> {
        require(
            bytes.len() as u64 <= MAX_INDEX_BYTES,
            "delta index exceeds its size limit",
        )?;
        let index: Self = serde_json::from_slice(bytes)
            .map_err(|error| invalid(format!("invalid delta index: {error}")))?;
        index.validate(expected)?;
        Ok(index)
    }

    pub fn validate(&self, expected: &str) -> Result<(), PackError> {
        require(
            self.version == 1
                && valid_digest(expected)
                && self.archive_sha256 == expected
                && (1..=MAX_ARCHIVE_BYTES).contains(&self.archive_size)
                && (1..=MAX_SEGMENTS).contains(&self.segments.len()),
            "invalid delta index identity or size",
        )?;
        let mut next = 0_u64;
        for segment in &self.segments {
            require(
                segment.offset == next && segment.length != 0 && valid_digest(&segment.sha256),
                "invalid delta segment",
            )?;
            next = next
                .checked_add(segment.length)
                .ok_or_else(|| invalid("delta segment overflow"))?;
            require(
                next <= self.archive_size,
                "delta segment exceeds archive size",
            )?;
        }
        require(
            next == self.archive_size,
            "delta index does not cover the archive",
        )
    }

    pub fn from_oci(file: &mut File) -> Result<Self, PackError> {
        let archive_size = file.metadata()?.len();
        require(
            (1..=MAX_ARCHIVE_BYTES).contains(&archive_size),
            "OCI archive exceeds delta size limit",
        )?;
        let mut layers = layers(file)?;
        layers.sort_unstable_by_key(|segment| segment.offset);
        let mut archive_hash = Sha256::new();
        let mut segments = Vec::new();
        let mut offset = 0_u64;
        for blob in layers {
            require(blob.offset >= offset, "overlapping OCI blobs")?;
            if offset < blob.offset {
                segments.push(hash_segment(
                    file,
                    offset,
                    blob.offset - offset,
                    &mut archive_hash,
                )?);
            }
            let segment = hash_segment(file, blob.offset, blob.length, &mut archive_hash)?;
            require(segment.sha256 == blob.sha256, "OCI blob digest mismatch")?;
            offset = blob.offset + blob.length;
            segments.push(segment);
        }
        if offset < archive_size {
            segments.push(hash_segment(
                file,
                offset,
                archive_size - offset,
                &mut archive_hash,
            )?);
        }
        let archive_sha256 = hex::encode(archive_hash.finalize());
        let index = Self {
            version: 1,
            archive_sha256,
            archive_size,
            segments,
        };
        index.validate(&index.archive_sha256)?;
        Ok(index)
    }
}

/// Find candidate OCI blobs in an existing package without reading their bodies.
pub fn layers(file: &mut File) -> Result<Vec<Segment>, PackError> {
    let archive_size = file.metadata()?.len();
    require(
        (1..=MAX_ARCHIVE_BYTES).contains(&archive_size),
        "OCI archive exceeds delta size limit",
    )?;
    let (start, length) = {
        let mut zip = archive::open_zip(&mut *file)?;
        let (manifest, _) = archive::read_manifest(&mut zip)?;
        let RuntimePackageManifest::V2(manifest) = manifest else {
            return Err(invalid("delta indexes require an OCI package"));
        };
        require(
            manifest.workload.profile == OCI_PROFILE,
            "delta indexes require an OCI package",
        )?;
        let entry = zip.by_name(&manifest.workload.entry)?;
        require(
            entry.compression() == zip::CompressionMethod::Stored
                && entry.compressed_size() == entry.size(),
            "OCI image tar must be stored without ZIP compression",
        )?;
        (
            entry
                .data_start()
                .ok_or_else(|| invalid("missing OCI image byte offset"))?,
            entry.size(),
        )
    };
    require(
        start
            .checked_add(length)
            .is_some_and(|end| end <= archive_size),
        "OCI image exceeds archive size",
    )?;
    let view = Window::new(file, start, length)?;
    Ok(layout::blob_ranges(view, length)?
        .into_iter()
        .map(|(offset, length, sha256)| Segment {
            offset: start + offset,
            length,
            sha256,
        })
        .collect())
}

fn hash_segment(
    file: &mut File,
    offset: u64,
    length: u64,
    archive: &mut Sha256,
) -> Result<Segment, PackError> {
    file.seek(SeekFrom::Start(offset))?;
    let mut hash = Sha256::new();
    let mut remaining = length;
    let mut buffer = [0; 64 * 1024];
    while remaining != 0 {
        let len = remaining.min(buffer.len() as u64) as usize;
        file.read_exact(&mut buffer[..len])?;
        hash.update(&buffer[..len]);
        archive.update(&buffer[..len]);
        remaining -= len as u64;
    }
    Ok(Segment {
        offset,
        length,
        sha256: hex::encode(hash.finalize()),
    })
}

struct Window<'a> {
    file: &'a mut File,
    start: u64,
    len: u64,
    position: u64,
}

impl<'a> Window<'a> {
    fn new(file: &'a mut File, start: u64, len: u64) -> io::Result<Self> {
        file.seek(SeekFrom::Start(start))?;
        Ok(Self {
            file,
            start,
            len,
            position: 0,
        })
    }
}

impl Read for Window<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let length = (self.len - self.position).min(buffer.len() as u64) as usize;
        let read = self.file.read(&mut buffer[..length])?;
        self.position += read as u64;
        Ok(read)
    }
}

impl Seek for Window<'_> {
    fn seek(&mut self, position: SeekFrom) -> io::Result<u64> {
        let offset = match position {
            SeekFrom::Start(offset) => i128::from(offset),
            SeekFrom::End(offset) => i128::from(self.len) + i128::from(offset),
            SeekFrom::Current(offset) => i128::from(self.position) + i128::from(offset),
        };
        if !(0..=i128::from(self.len)).contains(&offset) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "seek outside OCI image",
            ));
        }
        self.file
            .seek(SeekFrom::Start(self.start + offset as u64))?;
        self.position = offset as u64;
        Ok(self.position)
    }
}

#[derive(Clone, Debug)]
pub struct Store(PathBuf);

impl Store {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self(root.into())
    }

    pub fn blob_path(&self, digest: &str) -> Result<PathBuf, PackError> {
        require(valid_digest(digest), "invalid delta blob digest")?;
        Ok(self.0.join("blobs/sha256").join(digest))
    }

    fn index_path(&self, digest: &str) -> Result<PathBuf, PackError> {
        require(valid_digest(digest), "invalid delta archive digest")?;
        Ok(self.0.join("indexes").join(format!("{digest}.json")))
    }

    pub fn index(&self, digest: &str) -> Result<Index, PackError> {
        let file = File::open(self.index_path(digest)?)?;
        let mut bytes = Vec::new();
        file.take(MAX_INDEX_BYTES + 1).read_to_end(&mut bytes)?;
        Index::parse(&bytes, digest)
    }

    pub fn publish(&self, index: &Index) -> Result<(), PackError> {
        index.validate(&index.archive_sha256)?;
        let path = self.index_path(&index.archive_sha256)?;
        let dir = path.parent().unwrap();
        fs::create_dir_all(dir)?;
        let mut temp = tempfile::NamedTempFile::new_in(dir)?;
        serde_json::to_writer(&mut temp, index).map_err(|error| invalid(error.to_string()))?;
        require(
            temp.as_file().metadata()?.len() <= MAX_INDEX_BYTES,
            "delta index exceeds its size limit",
        )?;
        temp.as_file().sync_all()?;
        temp.persist(path).map_err(|error| error.error)?;
        Ok(())
    }

    /// Copy one exact segment into the store. A failed checksum leaves no cache entry.
    pub fn cache_segment(&self, segment: &Segment, source: impl Read) -> Result<(), PackError> {
        let path = self.blob_path(&segment.sha256)?;
        let dir = path.parent().unwrap();
        fs::create_dir_all(dir)?;
        let mut file = tempfile::NamedTempFile::new_in(dir)?;
        copy_verified(segment, source, &mut file)?;
        file.as_file().sync_all()?;
        file.persist(path).map_err(|error| error.error)?;
        Ok(())
    }

    pub fn open_blob(&self, segment: &Segment) -> Result<File, PackError> {
        let file = File::open(self.blob_path(&segment.sha256)?)?;
        let metadata = file.metadata()?;
        require(
            metadata.is_file() && metadata.len() == segment.length,
            "delta blob size mismatch",
        )?;
        Ok(file)
    }

    pub fn assemble(&self, index: &Index, mut output: impl Write) -> Result<(), PackError> {
        index.validate(&index.archive_sha256)?;
        let mut hash = Sha256::new();
        let mut output = HashedWriter {
            output: &mut output,
            hash: &mut hash,
        };
        for segment in &index.segments {
            copy_verified(segment, self.open_blob(segment)?, &mut output)?;
        }
        require(
            hex::encode(hash.finalize()) == index.archive_sha256,
            "assembled archive SHA-256 mismatch",
        )
    }
}

pub fn copy_verified(
    segment: &Segment,
    source: impl Read,
    output: impl Write,
) -> Result<(), PackError> {
    let (digest, size) = archive::hash_and_copy(source, output, segment.length)?;
    require(
        size == segment.length && hex::encode(digest) == segment.sha256,
        "delta segment checksum mismatch",
    )
}

struct HashedWriter<'a, W> {
    output: &'a mut W,
    hash: &'a mut Sha256,
}

impl<W: Write> Write for HashedWriter<'_, W> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let written = self.output.write(bytes)?;
        self.hash.update(&bytes[..written]);
        Ok(written)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.output.flush()
    }
}
