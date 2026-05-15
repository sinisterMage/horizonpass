//! Chromium Native Messaging host.
//!
//! Speaks the framed JSON protocol Chrome uses on stdin/stdout:
//!   - 4-byte little-endian message length
//!   - then that many bytes of UTF-8 JSON
//!
//! Requests this host accepts:
//!   {"op":"version"}                                       → version info
//!   {"op":"unlock", "password":"…"}                        → unlocks the vault
//!   {"op":"lookup", "domain":"example.com"}                → matching entries
//!   {"op":"session"}                                       → fresh session token
//!   {"op":"lock"}                                          → drop keys, exit
//!
//! Lifetime: one host process per native-messaging connection. The browser
//! restarts the host when the user re-opens the extension popup; therefore
//! the unlocked state lives only as long as the popup session.

use crate::crypto::{MasterKey, SessionToken};
use crate::storage;
use crate::vault::Plaintext;
use anyhow::{anyhow, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::io::{Read, Write};
use std::path::Path;

#[derive(Debug, Deserialize)]
struct Req {
    op: String,
    #[serde(default)]
    password: String,
    #[serde(default)]
    domain: String,
}

#[derive(Debug, Serialize)]
struct Resp<'a> {
    ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    data: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    version: Option<&'a str>,
}

pub fn run(vault_path: &Path) -> Result<()> {
    let mut stdin = std::io::stdin().lock();
    let mut stdout = std::io::stdout().lock();

    let vf = storage::read_file(vault_path)?;
    let salt = vf.decode_salt()?;
    let kdf = vf.kdf;
    let mut key: Option<MasterKey> = None;
    let mut plain: Option<Plaintext> = None;

    loop {
        let req = match read_message(&mut stdin)? {
            Some(req) => req,
            None => break,
        };
        let parsed: Req = match serde_json::from_value(req) {
            Ok(r) => r,
            Err(e) => {
                write_message(&mut stdout, &err(format!("bad request: {e}")))?;
                continue;
            }
        };
        let resp = match parsed.op.as_str() {
            "version" => Resp {
                ok: true,
                error: None,
                data: None,
                version: Some(crate::ffi::engine_version()),
            },
            "unlock" => {
                let k = MasterKey::derive(parsed.password.as_bytes(), &salt, &kdf)?;
                match storage::decrypt(&vf, &k) {
                    Ok(p) => {
                        plain = Some(p);
                        key = Some(k);
                        Resp { ok: true, error: None, data: None, version: None }
                    }
                    Err(e) => err(format!("unlock failed: {e}")),
                }
            }
            "lookup" => {
                let Some(p) = plain.as_ref() else {
                    write_message(&mut stdout, &err("locked".into()))?;
                    continue;
                };
                let matches: Vec<_> = p
                    .entries
                    .iter()
                    .filter(|e| e.matches_domain(&parsed.domain))
                    .map(|e| {
                        serde_json::json!({
                            "id": e.id,
                            "title": e.title,
                            "username": e.username,
                            "password": e.password,
                            "url": e.url,
                        })
                    })
                    .collect();
                Resp {
                    ok: true,
                    error: None,
                    data: Some(serde_json::json!({ "entries": matches })),
                    version: None,
                }
            }
            "session" => {
                if key.is_none() {
                    write_message(&mut stdout, &err("locked".into()))?;
                    continue;
                }
                let tok = SessionToken::new()?;
                Resp {
                    ok: true,
                    error: None,
                    data: Some(serde_json::json!({
                        "session_token": tok.as_str(),
                        "expires_in": 300,
                    })),
                    version: None,
                }
            }
            "lock" => {
                drop(key.take());
                drop(plain.take());
                write_message(&mut stdout, &Resp { ok: true, error: None, data: None, version: None })?;
                break;
            }
            other => err(format!("unknown op: {other}")),
        };
        write_message(&mut stdout, &resp)?;
    }
    Ok(())
}

fn err(msg: String) -> Resp<'static> {
    Resp { ok: false, error: Some(msg), data: None, version: None }
}

fn read_message<R: Read>(r: &mut R) -> Result<Option<Value>> {
    let mut len_buf = [0u8; 4];
    match r.read_exact(&mut len_buf) {
        Ok(()) => {}
        Err(ref e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e.into()),
    }
    let len = u32::from_le_bytes(len_buf) as usize;
    if len > 1 << 20 {
        return Err(anyhow!("message too large: {len}"));
    }
    let mut buf = vec![0u8; len];
    r.read_exact(&mut buf)?;
    Ok(Some(serde_json::from_slice(&buf)?))
}

fn write_message<W: Write, T: Serialize>(w: &mut W, value: &T) -> Result<()> {
    let json = serde_json::to_vec(value)?;
    let len = (json.len() as u32).to_le_bytes();
    w.write_all(&len)?;
    w.write_all(&json)?;
    w.flush()?;
    Ok(())
}
