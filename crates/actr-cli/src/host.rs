//! Typed entry point for purpose-built service executables.
//!
//! An embedding binary selects the available commands before parsing any input.
//! A provider runs with the privileges of its own process and has to authorize
//! the requested operation independently. This crate never supplies credentials,
//! starts a privileged fallback or selects a provider from the command line.

use anyhow::Result;
use std::{future::Future, path::PathBuf};
use uuid::Uuid;

mod parser;

/// Operations supported by this particular process.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Capability {
    Agent,
    Broker,
    Workload,
    ManagedRelay,
    /// Verify and select a runtime without release signing or other administration.
    RuntimeManager,
    Operator,
}

/// Arguments that passed the selected host's command grammar.
#[derive(Debug, Eq, PartialEq)]
pub enum Command {
    Version,
    Agent {
        root: PathBuf,
        config: PathBuf,
    },
    Broker {
        root: PathBuf,
        service: Uuid,
    },
    Workload {
        root: PathBuf,
        deployment: PathBuf,
    },
    ManagedRelay {
        directory: PathBuf,
        ipc: PathBuf,
        guest_uid: u32,
        deployment: PathBuf,
    },
    /// A recognized operator operation and its unmodified parameters.
    Operator(Vec<String>),
}

/// A caller supplies the implementation at compile time. The capabilities
/// and the implementation belong to the same instance.
pub trait Host {
    fn capabilities(&self) -> &[Capability];
    fn execute(&self, command: Command) -> impl Future<Output = Result<()>>;
}

/// Dispatch one command, handling help and argument diagnostics through clap.
pub async fn run(host: &impl Host) -> Result<()> {
    let command = parser::parse(host.capabilities(), std::env::args_os())
        .unwrap_or_else(|error| error.exit());
    host.execute(command).await
}
