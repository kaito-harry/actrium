//! Local operator workflow for Fresh VMs. An observation never grants a boot
//! or a deployment. Supply independently reviewed files to each write command.
use actr_protocol::{app_profile::jcs, verifier::hash_bytes};
use anyhow::{Context, Result, ensure};
use asp_protocol::{
    Action,
    authorization::{DirectDeploymentApproval, FreshBootBinding},
    local::Release,
};
use clap::{Parser, Subcommand};
use loran_asp::store::Store;
use serde::de::DeserializeOwned;
use std::{
    fs,
    path::{Path, PathBuf},
};
use uuid::Uuid;

#[derive(Parser)]
struct Args {
    #[arg(long)]
    store: PathBuf,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Inspect a non-authoritative mTLS boot observation.
    Observe { pool: Uuid },
    /// Bind an independently reviewed boot and a fresh challenge.
    Bind { boot: PathBuf, materials: PathBuf },
    /// Export public evidence for separate platform appraisal.
    Evidence { boot: PathBuf },
    /// Reserve the exact verified release. Does not enqueue a task.
    Prepare {
        boot: PathBuf,
        release: PathBuf,
        metadata: PathBuf,
    },
    /// Approve an already assigned deployment after appraisal.
    Approve {
        approval: PathBuf,
        metadata: PathBuf,
    },
    /// Restart an authorized deployment with a fresh operation ID.
    Restart { service: Uuid, request: Uuid },
    /// Drain a service before switching its underlying VM.
    Stop { service: Uuid, request: Uuid },
}
fn json<T: DeserializeOwned>(p: &Path) -> Result<T> {
    Ok(serde_json::from_slice(&fs::read(p)?)?)
}
struct Metadata {
    manifest: String,
    signature: Vec<u8>,
    lock: Option<String>,
}
impl Metadata {
    fn read(dir: &Path) -> Result<Self> {
        let lock = dir.join("manifest.lock.toml");
        Ok(Self {
            manifest: fs::read_to_string(dir.join("manifest.toml"))?,
            signature: fs::read(dir.join("manifest.sig"))?,
            lock: if lock.try_exists()? {
                Some(fs::read_to_string(lock)?)
            } else {
                None
            },
        })
    }
}
fn main() -> Result<()> {
    let args = Args::parse();
    let store = Store::open_existing(&args.store)?;
    match args.command {
        Command::Observe { pool } => println!(
            "{}",
            serde_json::to_string(&store.fresh_boot_observation(pool)?)?
        ),
        Command::Bind { boot, materials } => {
            let boot: FreshBootBinding = json(&boot)?;
            let materials = json(&materials)?;
            let observed = store
                .fresh_boot_observation(boot.pool_id)?
                .context("missing boot observation")?;
            ensure!(
                observed.agent_spki_sha256 == boot.agent_spki_sha256
                    && observed.host_identity_sha256 == boot.host_identity_sha256
                    && observed.rootfs_sha256 == boot.rootfs_sha256
                    && observed.service_id.is_none_or(|s| s == boot.service_id),
                "different boot observation"
            );
            store.register_fresh_test_pool(&boot)?;
            store.set_boot_materials(&boot, &materials)?;
        }
        Command::Evidence { boot } => {
            let report = store
                .boot_evidence(&json(&boot)?)?
                .context("evidence not yet received")?;
            println!("{}", serde_json::to_string(&report)?);
        }
        Command::Prepare {
            boot,
            release,
            metadata,
        } => {
            let r: Release = json(&release)?;
            let m = Metadata::read(&metadata)?;
            let id = store.prepare_direct_package(
                &json(&boot)?,
                &r,
                m.manifest.as_bytes(),
                &m.signature,
                m.lock.as_deref(),
            )?;
            println!("{} {}", id, hex::encode(r.digest()?));
        }
        Command::Approve { approval, metadata } => {
            let a: DirectDeploymentApproval = json(&approval)?;
            let m = Metadata::read(&metadata)?;
            let e = store
                .boot_evidence(&a.boot)?
                .context("missing reviewed evidence")?;
            ensure!(
                e.launcher == a.deployment.launcher
                    && hash_bytes(jcs(&e.inventory).as_bytes()) == a.deployment.inventory,
                "approval does not match boot evidence"
            );
            store.approve_direct_test_deployment(
                &a,
                &m.manifest,
                &m.signature,
                m.lock.as_deref(),
            )?;
            println!(
                "{}",
                hex::encode(store.require_current_direct_test_approval(&a)?)
            );
        }
        Command::Restart { service, request } => {
            let s = store.service(service)?;
            ensure!(
                s.deployment.is_some() && s.state == "running",
                "service is not running"
            );
            let op = store.action(
                service,
                Action::Restart,
                &format!("operator-restart:{request}"),
            )?;
            println!("{}", op.id);
        }
        Command::Stop { service, request } => {
            let op = store.action(service, Action::Stop, &format!("operator-stop:{request}"))?;
            println!("{}", op.id);
        }
    }
    Ok(())
}
