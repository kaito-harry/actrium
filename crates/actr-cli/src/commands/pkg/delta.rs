use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::PathBuf;

use actr_pack::oci::{
    OciArchive, OciLimits,
    delta::{Index, MAX_ARCHIVE_BYTES, MAX_INDEX_BYTES, Store, copy_verified},
};
use anyhow::{Result, ensure};
use clap::Subcommand;

use super::load_verifying_key;
use crate::core::CommandResult;

#[derive(clap::Args, Debug)]
pub struct Args {
    #[command(subcommand)]
    command: DeltaCommand,
}

#[derive(Subcommand, Debug)]
enum DeltaCommand {
    /// Export missing content-addressed segments and a pending index for a signed package.
    Prepare {
        #[arg(long)]
        package: PathBuf,
        #[arg(long)]
        store: PathBuf,
        #[arg(long)]
        index: PathBuf,
    },
    /// Verify staged segments and make the index available to the package distributor.
    Publish {
        #[arg(long)]
        store: PathBuf,
        #[arg(long)]
        index: PathBuf,
        /// The trusted Publisher verification key.
        #[arg(long)]
        pubkey: PathBuf,
    },
}

impl Args {
    pub fn execute(&self) -> Result<CommandResult> {
        let (index, written) = match &self.command {
            DeltaCommand::Prepare {
                package,
                store,
                index: output,
            } => {
                let mut file = File::open(package)?;
                let index = Index::from_oci(&mut file)?;
                let store = Store::new(store);
                let mut written = 0;
                for segment in &index.segments {
                    if store
                        .open_blob(segment)
                        .and_then(|blob| copy_verified(segment, blob, std::io::sink()))
                        .is_ok()
                    {
                        continue;
                    }
                    file.seek(SeekFrom::Start(segment.offset))?;
                    store.cache_segment(segment, (&mut file).take(segment.length))?;
                    written += segment.length;
                }
                let directory = output
                    .parent()
                    .filter(|p| !p.as_os_str().is_empty())
                    .unwrap_or_else(|| std::path::Path::new("."));
                let mut temp = tempfile::NamedTempFile::new_in(directory)?;
                serde_json::to_writer(&mut temp, &index)?;
                temp.flush()?;
                temp.as_file().sync_all()?;
                temp.persist(output)?;
                (index, Some(written))
            }
            DeltaCommand::Publish {
                store,
                index,
                pubkey,
            } => {
                let mut raw = Vec::new();
                File::open(index)?
                    .take(MAX_INDEX_BYTES + 1)
                    .read_to_end(&mut raw)?;
                let candidate: Index = serde_json::from_slice(&raw)?;
                let index = Index::parse(&raw, &candidate.archive_sha256)?;
                let store = Store::new(store);
                let mut archive = tempfile::tempfile()?;
                store.assemble(&index, &mut archive)?;
                archive.rewind()?;
                let limits = OciLimits {
                    archive_bytes: MAX_ARCHIVE_BYTES,
                    ..Default::default()
                };
                let verified = OciArchive::snapshot(archive, limits)?
                    .verify(&load_verifying_key(pubkey)?, None)?;
                ensure!(
                    hex::encode(verified.archive_digest()) == index.archive_sha256,
                    "assembled package digest changed during verification"
                );
                store.publish(&index)?;
                (index, None)
            }
        };
        let report = serde_json::json!({
            "sha256": index.archive_sha256,
            "archive_bytes": index.archive_size,
            "segments": index.segments.len(),
            "written_bytes": written,
        });
        Ok(CommandResult::Success(report.to_string()))
    }
}
