//! Safe Rust wrappers around the Zig crypto engine's C ABI.
//!
//! Every function here is a thin shim that validates buffer sizes, calls
//! into Zig, and translates the integer return code into `Result<T, FfiError>`.
//! Callers should prefer `crypto::*` which composes these with vault-level
//! semantics; this module is the FFI boundary itself and has no policy.

use thiserror::Error;
use zeroize::Zeroize;

#[allow(non_camel_case_types)]
type c_int = std::os::raw::c_int;

pub const AES_KEY_LEN: usize = 32;
pub const AES_NONCE_LEN: usize = 12;
pub const AES_TAG_LEN: usize = 16;
pub const DEFAULT_SALT_LEN: usize = 16;

extern "C" {
    fn hp_argon2id(
        password: *const u8,
        password_len: usize,
        salt: *const u8,
        salt_len: usize,
        t_cost: u32,
        m_cost_kib: u32,
        parallelism: u32,
        out_key: *mut u8,
        out_key_len: usize,
    ) -> c_int;

    fn hp_aes256gcm_encrypt(
        key: *const u8,
        key_len: usize,
        plaintext: *const u8,
        plaintext_len: usize,
        aad: *const u8,
        aad_len: usize,
        out_nonce: *mut u8,
        out_ct: *mut u8,
        out_tag: *mut u8,
    ) -> c_int;

    fn hp_aes256gcm_decrypt(
        key: *const u8,
        key_len: usize,
        nonce: *const u8,
        nonce_len: usize,
        ciphertext: *const u8,
        ciphertext_len: usize,
        aad: *const u8,
        aad_len: usize,
        tag: *const u8,
        tag_len: usize,
        out_pt: *mut u8,
    ) -> c_int;

    fn hp_random_bytes(buf: *mut u8, buf_len: usize) -> c_int;

    fn hp_engine_version() -> *const std::os::raw::c_char;
}

#[derive(Debug, Error)]
pub enum FfiError {
    #[error("invalid argument to crypto engine")]
    InvalidArg,
    #[error("authentication failed — wrong key or tampered ciphertext")]
    AuthFail,
    #[error("internal crypto engine error")]
    Internal,
    #[error("buffer too small")]
    BufferTooSmall,
    #[error("unexpected engine return code {0}")]
    Unknown(c_int),
}

fn map(rc: c_int) -> Result<(), FfiError> {
    match rc {
        0 => Ok(()),
        -1 => Err(FfiError::InvalidArg),
        -2 => Err(FfiError::AuthFail),
        -3 => Err(FfiError::Internal),
        -4 => Err(FfiError::BufferTooSmall),
        other => Err(FfiError::Unknown(other)),
    }
}

/// Derive a 32-byte key from `password` and `salt` using Argon2id.
pub fn argon2id_kdf(
    password: &[u8],
    salt: &[u8],
    t: u32,
    m_kib: u32,
    p: u32,
) -> Result<[u8; AES_KEY_LEN], FfiError> {
    let mut key = [0u8; AES_KEY_LEN];
    let rc = unsafe {
        hp_argon2id(
            password.as_ptr(),
            password.len(),
            salt.as_ptr(),
            salt.len(),
            t,
            m_kib,
            p,
            key.as_mut_ptr(),
            key.len(),
        )
    };
    match map(rc) {
        Ok(()) => Ok(key),
        Err(e) => {
            key.zeroize();
            Err(e)
        }
    }
}

pub struct Sealed {
    pub nonce: [u8; AES_NONCE_LEN],
    pub ciphertext: Vec<u8>,
    pub tag: [u8; AES_TAG_LEN],
}

/// Encrypt `plaintext` under a 32-byte `key` with random nonce.
pub fn aes256gcm_encrypt(key: &[u8], plaintext: &[u8], aad: &[u8]) -> Result<Sealed, FfiError> {
    if key.len() != AES_KEY_LEN {
        return Err(FfiError::InvalidArg);
    }
    let mut nonce = [0u8; AES_NONCE_LEN];
    let mut tag = [0u8; AES_TAG_LEN];
    let mut ct = vec![0u8; plaintext.len()];
    let aad_ptr = if aad.is_empty() {
        std::ptr::null()
    } else {
        aad.as_ptr()
    };
    let rc = unsafe {
        hp_aes256gcm_encrypt(
            key.as_ptr(),
            key.len(),
            plaintext.as_ptr(),
            plaintext.len(),
            aad_ptr,
            aad.len(),
            nonce.as_mut_ptr(),
            ct.as_mut_ptr(),
            tag.as_mut_ptr(),
        )
    };
    map(rc)?;
    Ok(Sealed { nonce, ciphertext: ct, tag })
}

pub fn aes256gcm_decrypt(
    key: &[u8],
    nonce: &[u8],
    ciphertext: &[u8],
    aad: &[u8],
    tag: &[u8],
) -> Result<Vec<u8>, FfiError> {
    if key.len() != AES_KEY_LEN
        || nonce.len() != AES_NONCE_LEN
        || tag.len() != AES_TAG_LEN
    {
        return Err(FfiError::InvalidArg);
    }
    let mut pt = vec![0u8; ciphertext.len()];
    let aad_ptr = if aad.is_empty() {
        std::ptr::null()
    } else {
        aad.as_ptr()
    };
    let rc = unsafe {
        hp_aes256gcm_decrypt(
            key.as_ptr(),
            key.len(),
            nonce.as_ptr(),
            nonce.len(),
            ciphertext.as_ptr(),
            ciphertext.len(),
            aad_ptr,
            aad.len(),
            tag.as_ptr(),
            tag.len(),
            pt.as_mut_ptr(),
        )
    };
    map(rc)?;
    Ok(pt)
}

pub fn random_bytes(buf: &mut [u8]) -> Result<(), FfiError> {
    if buf.is_empty() {
        return Ok(());
    }
    let rc = unsafe { hp_random_bytes(buf.as_mut_ptr(), buf.len()) };
    map(rc)
}

pub fn engine_version() -> &'static str {
    unsafe {
        let p = hp_engine_version();
        let cstr = std::ffi::CStr::from_ptr(p);
        cstr.to_str().unwrap_or("unknown")
    }
}
