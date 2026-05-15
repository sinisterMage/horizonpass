//! Vault data model and on-disk file format.
//!
//! The on-disk file is JSON with base64-encoded binary fields. The header
//! (magic, version, KDF params, salt, nonce, tag) is in cleartext; only the
//! `ciphertext` field is encrypted, and its plaintext is itself JSON
//! representing the entry list.
//!
//! See ARCHITECTURE.md for the exact schema and rationale.

use anyhow::{anyhow, Context, Result};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

pub const MAGIC: &str = "HORIZONPASS";
pub const VERSION: u32 = 1;

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct KdfParams {
    pub t: u32,
    pub m_kib: u32,
    pub p: u32,
}

impl Default for KdfParams {
    fn default() -> Self {
        // Defaults from the spec: t=3, m=65536 KiB (64 MiB), p=4.
        Self { t: 3, m_kib: 65536, p: 4 }
    }
}

#[derive(Debug, Serialize, Deserialize)]
pub struct VaultFile {
    pub magic: String,
    pub version: u32,
    pub kdf: KdfParams,
    /// base64 of the Argon2id salt.
    pub salt: String,
    /// base64 of the AES-GCM 96-bit nonce.
    pub nonce: String,
    /// base64 of the AES-GCM 128-bit tag.
    pub tag: String,
    /// base64 of the AES-GCM ciphertext over `Plaintext`.
    pub ciphertext: String,
}

impl VaultFile {
    pub fn decode_salt(&self) -> Result<Vec<u8>> {
        STANDARD.decode(&self.salt).context("decode salt")
    }
    pub fn decode_nonce(&self) -> Result<Vec<u8>> {
        STANDARD.decode(&self.nonce).context("decode nonce")
    }
    pub fn decode_tag(&self) -> Result<Vec<u8>> {
        STANDARD.decode(&self.tag).context("decode tag")
    }
    pub fn decode_ciphertext(&self) -> Result<Vec<u8>> {
        STANDARD.decode(&self.ciphertext).context("decode ciphertext")
    }

    pub fn validate_magic(&self) -> Result<()> {
        if self.magic != MAGIC {
            return Err(anyhow!("not a HorizonPass vault file"));
        }
        if self.version != VERSION {
            return Err(anyhow!(
                "unsupported vault version {}, expected {}",
                self.version,
                VERSION
            ));
        }
        Ok(())
    }
}

/// The decrypted vault payload — the JSON inside the AEAD envelope.
#[derive(Debug, Default, Serialize, Deserialize, Clone)]
pub struct Plaintext {
    pub entries: Vec<Entry>,
    /// Monotonic counter incremented on every save. Used to break sync ties.
    pub revision: u64,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct Entry {
    pub id: String,
    pub title: String,
    pub username: String,
    pub password: String,
    pub url: String,
    pub notes: String,
    /// Unix epoch seconds, last modification.
    pub updated_at: u64,
}

impl Entry {
    pub fn new(title: String) -> Self {
        Self {
            id: new_id(),
            title,
            username: String::new(),
            password: String::new(),
            url: String::new(),
            notes: String::new(),
            updated_at: now_secs(),
        }
    }

    /// Best-effort match: returns true if `query` is a case-insensitive
    /// substring of title, username, or url.
    pub fn matches(&self, query: &str) -> bool {
        let q = query.to_lowercase();
        self.title.to_lowercase().contains(&q)
            || self.username.to_lowercase().contains(&q)
            || self.url.to_lowercase().contains(&q)
    }

    /// True if `domain` (a hostname like `example.com`) appears as a suffix
    /// of the entry's URL host. Used by the browser extension lookup path.
    pub fn matches_domain(&self, domain: &str) -> bool {
        if self.url.is_empty() {
            return false;
        }
        let host = match url_host(&self.url) {
            Some(h) => h.to_lowercase(),
            None => return false,
        };
        let d = domain.to_lowercase();
        host == d || host.ends_with(&format!(".{d}"))
    }
}

impl Drop for Entry {
    fn drop(&mut self) {
        // Best-effort wipe of secret fields. `Vec<u8>` would be safer; the
        // `String` allocator can leave fragments after realloc. The vault
        // file itself stays encrypted at rest, so this is defense in depth.
        unsafe {
            self.password.as_bytes_mut().zeroize();
            self.notes.as_bytes_mut().zeroize();
        }
    }
}

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn new_id() -> String {
    let mut buf = [0u8; 16];
    let _ = crate::ffi::random_bytes(&mut buf);
    hex::encode(buf)
}

fn url_host(url: &str) -> Option<&str> {
    let rest = url.strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))
        .unwrap_or(url);
    let end = rest
        .find(|c: char| c == '/' || c == ':' || c == '?' || c == '#')
        .unwrap_or(rest.len());
    let host = &rest[..end];
    if host.is_empty() { None } else { Some(host) }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn domain_match_basic() {
        let mut e = Entry::new("GitHub".into());
        e.url = "https://github.com/login".into();
        assert!(e.matches_domain("github.com"));
        assert!(!e.matches_domain("gist.com"));
    }
    #[test]
    fn domain_match_subdomain() {
        let mut e = Entry::new("Mail".into());
        e.url = "https://mail.example.com/inbox".into();
        assert!(e.matches_domain("example.com"));
    }
}
