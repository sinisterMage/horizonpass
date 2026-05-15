//! On-disk vault file I/O.
//!
//! Writes go through a `.tmp` file + atomic rename, so a crash mid-write
//! cannot leave a half-encrypted vault. File mode is 0600 on Unix.

use crate::crypto::MasterKey;
use crate::vault::{KdfParams, Plaintext, VaultFile, MAGIC, VERSION};
use anyhow::{anyhow, Context, Result};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

pub fn default_vault_path() -> Result<PathBuf> {
    let dir = dirs::data_dir()
        .ok_or_else(|| anyhow!("could not determine XDG data dir"))?
        .join("horizonpass");
    fs::create_dir_all(&dir).context("creating data dir")?;
    Ok(dir.join("vault.hpv"))
}

/// Create an empty vault. Prompts for a master password on stdin/tty.
pub fn init_empty(path: &Path) -> Result<()> {
    use rpassword::prompt_password;

    if path.exists() {
        return Err(anyhow!(
            "vault already exists at {} — refusing to overwrite",
            path.display()
        ));
    }

    let pw1 = prompt_password("New master password: ").context("read password")?;
    let pw2 = prompt_password("Confirm master password: ").context("read password")?;
    if pw1 != pw2 {
        return Err(anyhow!("passwords did not match"));
    }
    if pw1.len() < 8 {
        return Err(anyhow!("master password must be at least 8 characters"));
    }

    let kdf = KdfParams::default();
    let salt = crate::crypto::fresh_salt()?;
    let key = MasterKey::derive(pw1.as_bytes(), &salt, &kdf)?;
    let plain = Plaintext::default();
    write_vault(path, &kdf, &salt, &key, &plain)?;
    println!("Initialized empty vault at {}", path.display());
    Ok(())
}

pub fn read_file(path: &Path) -> Result<VaultFile> {
    let bytes = fs::read(path).with_context(|| format!("read {}", path.display()))?;
    let vf: VaultFile = serde_json::from_slice(&bytes).context("parse vault json")?;
    vf.validate_magic()?;
    Ok(vf)
}

pub fn read_raw_bytes(path: &Path) -> Result<Vec<u8>> {
    fs::read(path).with_context(|| format!("read {}", path.display()))
}

pub fn write_raw_bytes(path: &Path, bytes: &[u8]) -> Result<()> {
    // Validate before writing so we don't corrupt a good vault with junk.
    let vf: VaultFile = serde_json::from_slice(bytes).context("parse incoming vault")?;
    vf.validate_magic()?;
    atomic_write(path, bytes)
}

/// Serialize `Plaintext`, encrypt, and atomically write the vault file.
pub fn write_vault(
    path: &Path,
    kdf: &KdfParams,
    salt: &[u8],
    key: &MasterKey,
    plain: &Plaintext,
) -> Result<()> {
    let mut json = serde_json::to_vec(plain).context("serialize plaintext")?;
    let sealed = key.seal(&json)?;
    // Wipe plaintext immediately after sealing.
    crate::crypto::wipe(&mut json);

    let vf = VaultFile {
        magic: MAGIC.to_string(),
        version: VERSION,
        kdf: *kdf,
        salt: STANDARD.encode(salt),
        nonce: STANDARD.encode(sealed.nonce),
        tag: STANDARD.encode(sealed.tag),
        ciphertext: STANDARD.encode(&sealed.ciphertext),
    };
    let bytes = serde_json::to_vec_pretty(&vf).context("serialize vault file")?;
    atomic_write(path, &bytes)
}

/// Decrypt the on-disk vault, returning the in-memory plaintext.
pub fn decrypt(vf: &VaultFile, key: &MasterKey) -> Result<Plaintext> {
    let nonce = vf.decode_nonce()?;
    let tag = vf.decode_tag()?;
    let ct = vf.decode_ciphertext()?;
    let mut pt = key.open(&nonce, &ct, &tag)?;
    let plain: Plaintext = serde_json::from_slice(&pt).context("parse plaintext json")?;
    crate::crypto::wipe(&mut pt);
    Ok(plain)
}

fn atomic_write(path: &Path, bytes: &[u8]) -> Result<()> {
    let parent = path
        .parent()
        .ok_or_else(|| anyhow!("vault path has no parent"))?;
    fs::create_dir_all(parent).context("create vault parent dir")?;
    let tmp = parent.join(format!(
        ".{}.tmp",
        path.file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("vault.hpv")
    ));
    {
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&tmp)
            .with_context(|| format!("open tmp {}", tmp.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut perms = f.metadata()?.permissions();
            perms.set_mode(0o600);
            let _ = f.set_permissions(perms);
        }
        f.write_all(bytes).context("write tmp")?;
        f.sync_all().context("fsync tmp")?;
    }
    fs::rename(&tmp, path).context("atomic rename")?;
    Ok(())
}
