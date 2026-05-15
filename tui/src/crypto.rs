//! Vault-level crypto helpers built on top of the Zig FFI.
//!
//! All `MasterKey` instances are zeroed on drop; the byte slice never
//! escapes this module except through the `seal`/`open` methods.

use crate::ffi::{self, AES_KEY_LEN, DEFAULT_SALT_LEN};
use crate::vault::KdfParams;
use anyhow::{anyhow, Result};
use zeroize::{Zeroize, ZeroizeOnDrop};

const AEAD_AAD: &[u8] = b"horizonpass-vault-v1";

#[derive(ZeroizeOnDrop)]
pub struct MasterKey(pub [u8; AES_KEY_LEN]);

impl MasterKey {
    /// Derive a master key from `password` + `salt` under the configured KDF.
    pub fn derive(password: &[u8], salt: &[u8], p: &KdfParams) -> Result<Self> {
        let key = ffi::argon2id_kdf(password, salt, p.t, p.m_kib, p.p)
            .map_err(|e| anyhow!("argon2id: {e}"))?;
        Ok(MasterKey(key))
    }

    pub fn seal(&self, plaintext: &[u8]) -> Result<ffi::Sealed> {
        ffi::aes256gcm_encrypt(&self.0, plaintext, AEAD_AAD).map_err(|e| anyhow!("encrypt: {e}"))
    }

    pub fn open(
        &self,
        nonce: &[u8],
        ciphertext: &[u8],
        tag: &[u8],
    ) -> Result<Vec<u8>> {
        ffi::aes256gcm_decrypt(&self.0, nonce, ciphertext, AEAD_AAD, tag)
            .map_err(|e| anyhow!("decrypt: {e}"))
    }
}

/// Fill a buffer of bytes with a CSPRNG draw from the engine.
pub fn random(len: usize) -> Result<Vec<u8>> {
    let mut buf = vec![0u8; len];
    ffi::random_bytes(&mut buf).map_err(|e| anyhow!("rng: {e}"))?;
    Ok(buf)
}

/// Generate a fresh salt for a brand-new vault.
pub fn fresh_salt() -> Result<Vec<u8>> {
    random(DEFAULT_SALT_LEN)
}

/// A short-lived bearer token issued to the browser extension. 32 random
/// bytes encoded base64, never persisted.
#[derive(ZeroizeOnDrop)]
pub struct SessionToken(String);

impl SessionToken {
    pub fn new() -> Result<Self> {
        use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
        let bytes = random(32)?;
        Ok(Self(URL_SAFE_NO_PAD.encode(&bytes)))
    }
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Zero a vector's contents in place. Used for plaintext blobs.
pub fn wipe(buf: &mut Vec<u8>) {
    buf.zeroize();
}
