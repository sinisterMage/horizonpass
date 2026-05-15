//! TOML config at `~/.config/horizonpass/config.toml`.
//!
//! Stores **no secrets** — only the VPS URL, the device name, the sync
//! interval, and the persisted sync token (which is a per-device bearer
//! issued by the VPS at setup time, not the master password). The token is
//! authority to push/pull ciphertext to the VPS; the VPS sees no plaintext.

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Config {
    /// VPS sync endpoint, e.g. `https://vault.example.com`.
    #[serde(default)]
    pub server_url: String,
    /// Stable per-device identifier — the VPS namespaces blobs by this.
    #[serde(default = "default_device")]
    pub device_name: String,
    /// Background sync interval in seconds. 0 disables auto-sync.
    #[serde(default = "default_interval")]
    pub sync_interval_secs: u64,
    /// Bearer token for the sync server. Issued during `setup_vps.sh`.
    #[serde(default)]
    pub sync_token: String,
    /// Trust the server's self-signed cert (TOFU). Pin its SHA-256 fingerprint.
    #[serde(default)]
    pub server_cert_sha256: String,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            server_url: String::new(),
            device_name: default_device(),
            sync_interval_secs: default_interval(),
            sync_token: String::new(),
            server_cert_sha256: String::new(),
        }
    }
}

fn default_device() -> String {
    hostname().unwrap_or_else(|| "device".into())
}
fn default_interval() -> u64 {
    300
}

fn hostname() -> Option<String> {
    std::env::var("HOSTNAME").ok().filter(|s| !s.is_empty()).or_else(|| {
        std::process::Command::new("hostname")
            .output()
            .ok()
            .and_then(|o| String::from_utf8(o.stdout).ok())
            .map(|s| s.trim().to_string())
    })
}

pub fn default_path() -> Result<PathBuf> {
    let dir = dirs::config_dir()
        .context("could not determine XDG config dir")?
        .join("horizonpass");
    fs::create_dir_all(&dir).context("create config dir")?;
    Ok(dir.join("config.toml"))
}

pub fn load(override_path: Option<&Path>) -> Result<Config> {
    let path = match override_path {
        Some(p) => p.to_path_buf(),
        None => default_path()?,
    };
    if !path.exists() {
        // First run: emit a stub config so the user can see the schema.
        let cfg = Config::default();
        let toml = toml::to_string_pretty(&cfg).context("serialize default config")?;
        fs::write(&path, toml).context("write default config")?;
        return Ok(cfg);
    }
    let raw = fs::read_to_string(&path).with_context(|| format!("read {}", path.display()))?;
    let cfg: Config = toml::from_str(&raw).context("parse config toml")?;
    Ok(cfg)
}
