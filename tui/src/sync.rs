//! VPS sync over HTTPS REST.
//!
//! Protocol decision (documented in ARCHITECTURE.md): plain HTTPS over a
//! single TLS connection with bearer-token auth. WebSocket adds no benefit
//! here — sync is on-demand, blobs are small, and a stateless REST shape
//! lets the server be a tiny Python http handler behind nginx.
//!
//! Endpoints (relative to `server_url`):
//!   GET  /v1/vault/{device}   →  raw vault.hpv bytes (200) or 404
//!   PUT  /v1/vault/{device}   ←  raw vault.hpv bytes
//! Auth: `Authorization: Bearer <token>` header on every request.
//!
//! Cert pinning: when `server_cert_sha256` is set in config, the request
//! only succeeds if the peer's leaf cert SHA-256 (DER) matches. This is
//! TOFU mode for self-signed VPS setups; otherwise we trust webpki roots.

use crate::config::Config;
use crate::storage;
use anyhow::{anyhow, Context, Result};
use rustls::client::danger::{
    HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier,
};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, Error as RustlsError, SignatureScheme};
use sha2::{Digest, Sha256};
use std::io::Read;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

fn require_configured(cfg: &Config) -> Result<()> {
    if cfg.server_url.is_empty() {
        return Err(anyhow!(
            "sync server_url is empty — set it in ~/.config/horizonpass/config.toml"
        ));
    }
    if cfg.sync_token.is_empty() {
        return Err(anyhow!("sync_token is empty — paste the token from setup_vps.sh"));
    }
    if cfg.device_name.is_empty() {
        return Err(anyhow!("device_name is empty in config"));
    }
    Ok(())
}

fn agent(cfg: &Config) -> Result<ureq::Agent> {
    // Ensure the global rustls crypto provider is installed exactly once.
    let _ = rustls::crypto::ring::default_provider().install_default();

    let tls = if cfg.server_cert_sha256.is_empty() {
        let mut roots = rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth()
    } else {
        let expected = decode_fingerprint(&cfg.server_cert_sha256)
            .context("invalid server_cert_sha256 hex")?;
        let mut cfg_b = rustls::ClientConfig::builder()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(PinnedVerifier { expected }))
            .with_no_client_auth();
        cfg_b.alpn_protocols = vec![b"http/1.1".to_vec()];
        cfg_b
    };

    Ok(ureq::AgentBuilder::new()
        .tls_config(Arc::new(tls))
        .timeout_connect(Duration::from_secs(10))
        .timeout_read(Duration::from_secs(30))
        .timeout_write(Duration::from_secs(30))
        .build())
}

pub fn push(cfg: &Config, vault_path: &Path) -> Result<()> {
    require_configured(cfg)?;
    let blob = storage::read_raw_bytes(vault_path)?;
    let url = format!(
        "{}/v1/vault/{}",
        cfg.server_url.trim_end_matches('/'),
        urlencode(&cfg.device_name)
    );
    let agent = agent(cfg)?;
    let resp = agent
        .put(&url)
        .set("Authorization", &format!("Bearer {}", cfg.sync_token))
        .set("Content-Type", "application/octet-stream")
        .send_bytes(&blob)
        .map_err(|e| anyhow!("sync push: {e}"))?;
    if resp.status() >= 300 {
        return Err(anyhow!("sync push: HTTP {}", resp.status()));
    }
    println!("Pushed {} bytes to {}", blob.len(), url);
    Ok(())
}

pub fn pull(cfg: &Config, vault_path: &Path) -> Result<()> {
    require_configured(cfg)?;
    let url = format!(
        "{}/v1/vault/{}",
        cfg.server_url.trim_end_matches('/'),
        urlencode(&cfg.device_name)
    );
    let agent = agent(cfg)?;
    let resp = agent
        .get(&url)
        .set("Authorization", &format!("Bearer {}", cfg.sync_token))
        .call()
        .map_err(|e| anyhow!("sync pull: {e}"))?;
    if resp.status() == 404 {
        return Err(anyhow!("no vault on server for device {}", cfg.device_name));
    }
    if resp.status() >= 300 {
        return Err(anyhow!("sync pull: HTTP {}", resp.status()));
    }
    let mut bytes = Vec::with_capacity(4096);
    resp.into_reader().take(16 * 1024 * 1024).read_to_end(&mut bytes)?;
    storage::write_raw_bytes(vault_path, &bytes)?;
    println!("Pulled {} bytes from {}", bytes.len(), url);
    Ok(())
}

fn urlencode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' => out.push(b as char),
            _ => out.push_str(&format!("%{:02X}", b)),
        }
    }
    out
}

fn decode_fingerprint(s: &str) -> Result<Vec<u8>> {
    let cleaned: String = s.chars().filter(|c| !matches!(*c, ':' | ' ' | '\n')).collect();
    Ok(hex::decode(cleaned)?)
}

#[derive(Debug)]
struct PinnedVerifier {
    expected: Vec<u8>,
}

impl ServerCertVerifier for PinnedVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, RustlsError> {
        let mut hasher = Sha256::new();
        hasher.update(end_entity.as_ref());
        let digest = hasher.finalize();
        if digest.as_slice() == self.expected.as_slice() {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(RustlsError::General(format!(
                "pinned cert mismatch: got {}",
                hex::encode(digest)
            )))
        }
    }

    fn verify_tls12_signature(
        &self,
        _m: &[u8],
        _c: &CertificateDer<'_>,
        _s: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _m: &[u8],
        _c: &CertificateDer<'_>,
        _s: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        use SignatureScheme::*;
        vec![
            ECDSA_NISTP256_SHA256,
            ECDSA_NISTP384_SHA384,
            ED25519,
            RSA_PSS_SHA256,
            RSA_PSS_SHA384,
            RSA_PSS_SHA512,
            RSA_PKCS1_SHA256,
            RSA_PKCS1_SHA384,
            RSA_PKCS1_SHA512,
        ]
    }
}
