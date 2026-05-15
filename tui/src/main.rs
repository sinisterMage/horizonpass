//! HorizonPass TUI entry point.
//!
//! Subcommands:
//!   horizonpass            — launch the interactive TUI
//!   horizonpass init       — create a fresh, empty vault on disk
//!   horizonpass sync push  — push the local encrypted blob to the VPS
//!   horizonpass sync pull  — fetch the encrypted blob from the VPS
//!   horizonpass session    — print a short-lived session token for the
//!                            browser extension (read from stdin: master pw)
//!
//! The TUI itself handles unlock, vault CRUD, search, and on-demand sync.

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use std::path::PathBuf;

mod app;
mod config;
mod crypto;
mod ffi;
mod nm_host;
mod storage;
mod sync;
mod ui;
mod vault;

#[derive(Parser)]
#[command(name = "horizonpass", version, about = "HorizonPass TUI password manager")]
struct Cli {
    /// Override the vault file path (default: $XDG_DATA_HOME/horizonpass/vault.hpv).
    #[arg(long, global = true)]
    vault: Option<PathBuf>,

    /// Override the config file path.
    #[arg(long, global = true)]
    config: Option<PathBuf>,

    #[command(subcommand)]
    cmd: Option<Cmd>,
}

#[derive(Subcommand)]
enum Cmd {
    /// Create a new empty vault file.
    Init,
    /// Push or pull the encrypted vault to/from the configured VPS.
    Sync {
        #[command(subcommand)]
        op: SyncOp,
    },
    /// Print a session token to stdout. Read master password from stdin.
    Session,
    /// Speak the Chromium Native Messaging protocol on stdin/stdout. The
    /// browser launches this directly; not for human use.
    NmHost,
}

#[derive(Subcommand)]
enum SyncOp {
    Push,
    Pull,
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    let cfg = config::load(cli.config.as_deref()).context("loading config")?;
    let vault_path = cli
        .vault
        .unwrap_or_else(|| storage::default_vault_path().expect("vault path"));

    match cli.cmd {
        None => app::run(&cfg, &vault_path),
        Some(Cmd::Init) => storage::init_empty(&vault_path),
        Some(Cmd::Sync { op: SyncOp::Push }) => sync::push(&cfg, &vault_path),
        Some(Cmd::Sync { op: SyncOp::Pull }) => sync::pull(&cfg, &vault_path),
        Some(Cmd::Session) => app::issue_session_token(&vault_path),
        Some(Cmd::NmHost) => nm_host::run(&vault_path),
    }
}
