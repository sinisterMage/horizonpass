# HorizonPass — Architecture

This document covers:

1. The **trust model** — what each component sees and what it doesn't.
2. The **vault file format** — bytes on disk.
3. The **FFI boundary** — how Rust talks to the Zig engine.
4. The **sync protocol** — wire shape between client and VPS.

## 1. Trust model

The user's master password and any key derived from it never leave the
machine that typed the password.

### Components and their visibility

| Component                            | Sees plaintext entries? | Sees master password? | Sees ciphertext? | Sees device list? |
| ------------------------------------ | :---------------------: | :--------------------: | :--------------: | :---------------: |
| Zig engine (per-process, FFI)        | yes (transient buffers) | yes (transient)        | yes              | no                |
| Rust TUI (`horizonpass` process)     | yes (decrypted in mem)  | yes (in mem until KDF) | yes              | yes (own device)  |
| `nm-host` (forked by Chrome)         | yes (decrypted in mem)  | yes (until unlock)     | yes              | yes (own device)  |
| Browser extension service worker     | only on user click      | momentarily (popup)    | no               | no                |
| Browser content script               | only the values it fills| no                     | no               | no                |
| VPS sync daemon                      | **never**               | **never**              | yes (opaque)     | yes (per device)  |
| Nginx on the VPS                     | **never**               | **never**              | yes (in transit) | yes (URL path)    |

### Adversary model

| Threat                                                                 | Mitigation                                                                                                                                       |
| ---------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------ |
| **VPS fully compromised** (attacker is root on the sync server).       | Attacker gets only the encrypted blobs and the per-device bearer token. Without the master password they cannot decrypt; AES-256-GCM tag binds. |
| **Network passive listener** between client and VPS.                   | TLS 1.2/1.3 on the wire; optional client-side cert pinning via `server_cert_sha256`.                                                             |
| **Local malicious extension** in the same browser.                     | Native Messaging is allow-listed by extension ID. The `com.horizonpass.host.json` manifest names exactly one `chrome-extension://…/` origin.    |
| **Local untrusted process** reading `/proc/self/mem` of the TUI.       | Best-effort: all key buffers in Zig go through a volatile `secureZero`. Rust uses `zeroize` on `MasterKey` and overwrites password strings.    |
| **Stolen disk image / backup** of the user's machine.                  | Vault is encrypted at rest with a key derived via Argon2id (t=3, m=64 MiB, p=4 by default). No keys hit disk.                                   |
| **Replay of a captured sync token.**                                   | Token authenticates only push/pull of opaque blobs; it gives no read access to plaintext. Rotate by re-running `setup_vps.sh` with `HP_REGEN_TOKEN=1`. |
| **Malicious server modifies stored blob.**                             | AES-GCM authentication tag → tampered blob fails to decrypt with `HP_ERR_AUTH_FAIL`. The TUI surfaces this as an unlock failure.                  |

### Things HorizonPass deliberately does **not** protect against

- A keylogger on the user's machine (out of scope — at that point all
  bets are off).
- An adversary who already has the master password.
- Side-channel timing leaks for Argon2id — the upstream Zig stdlib
  implementation is what it is; we do not claim constant-time.

## 2. Vault file format

The on-disk vault is one JSON document. Only `ciphertext` is encrypted;
everything else is in cleartext so that the file is self-describing and
the KDF parameters are recoverable without prior knowledge.

```jsonc
{
  "magic":     "HORIZONPASS",
  "version":   1,
  "kdf": {
    "t":      3,             // Argon2id iterations
    "m_kib":  65536,         // 64 MiB
    "p":      4              // parallelism
  },
  "salt":       "<base64; 16 bytes; per-vault, generated at init>",
  "nonce":      "<base64; 12 bytes; new random nonce every write>",
  "tag":        "<base64; 16 bytes; AES-GCM authentication tag>",
  "ciphertext": "<base64; AES-256-GCM ciphertext over Plaintext below>"
}
```

The plaintext payload — what the ciphertext decrypts to — is itself JSON:

```jsonc
{
  "revision": 7,                  // monotonic; bumped on every save
  "entries": [
    {
      "id":        "8f3e…",       // 128-bit random hex, stable across edits
      "title":     "GitHub",
      "username":  "octocat",
      "password":  "…",
      "url":       "https://github.com/login",
      "notes":     "",
      "updated_at": 1747200000     // Unix epoch seconds
    }
  ]
}
```

### AEAD parameters

- **Algorithm:** AES-256-GCM (96-bit nonce, 128-bit tag).
- **AAD:** the literal byte string `"horizonpass-vault-v1"`. The AAD
  binds the ciphertext to this schema version, so a downgrade to a
  hypothetical earlier format would fail authentication.
- **Nonce reuse:** the nonce is freshly drawn from `std.crypto.random`
  for every save. Vault writes go through a `.tmp` file + atomic
  rename, so a crash mid-write can never produce a half-written file
  that later replays a nonce.

### File permissions

On Unix systems the vault file is written with mode `0600` and lives
under `$XDG_DATA_HOME/horizonpass/` (typically `~/.local/share/…`).

## 3. FFI boundary (Rust ↔ Zig)

The Zig engine is built as a static library (`libhorizonpass_engine.a`)
and linked into the Rust binary at compile time. There is no shared
library, no dlopen, no plugin loading. The Cargo `build.rs` adds the
search path for the engine's `zig-out/lib/` directory; the Rust crate
imports the symbols via `extern "C"`.

### Surface

All exports live in
[`engine/include/horizonpass_engine.h`](engine/include/horizonpass_engine.h):

| Symbol                    | Purpose                                          |
| ------------------------- | ------------------------------------------------ |
| `hp_argon2id`             | Argon2id KDF                                      |
| `hp_aes256gcm_encrypt`    | seal with random 96-bit nonce                     |
| `hp_aes256gcm_decrypt`    | open, returns `HP_ERR_AUTH_FAIL` on tag mismatch  |
| `hp_random_bytes`         | CSPRNG draw                                       |
| `hp_secure_zero`          | volatile zero for caller-owned buffers            |
| `hp_engine_version`       | `"horizonpass-engine X.Y.Z"`                      |

Return codes:

| Constant                  | Meaning                                       |
| ------------------------- | --------------------------------------------- |
| `HP_OK             =  0`  | success                                        |
| `HP_ERR_INVALID_ARG=-1`   | bad pointer / length / parameter              |
| `HP_ERR_AUTH_FAIL  =-2`   | AEAD tag mismatch                              |
| `HP_ERR_INTERNAL   =-3`   | allocator or crypto error inside Zig          |
| `HP_ERR_BUFFER_TOO_SMALL=-4` | output buffer is shorter than required      |

### Ownership rules

- All input buffers are owned by the **caller**. The engine reads them
  read-only.
- All output buffers are also owned by the **caller**. The engine
  writes into them on success; on error it zeroes any partially
  written output.
- The engine zeroes any **transient stack buffer** it allocates that
  ever held key material. Heap allocations from `std.heap.c_allocator`
  used for Argon2 are released back via the same allocator.
- No heap allocation crosses the FFI boundary.

### Stability

Adding new exports is non-breaking. Changing or removing any existing
export is breaking — bump `version` in `build.zig.zon` and the major
version in `hp_engine_version`.

## 4. Sync protocol

A REST shape over HTTPS. The decision was REST-over-HTTPS rather than
WebSocket because:

- Sync is on-demand (the user presses `s` or `p`), not streaming.
- Blobs are small (≤16 MiB hard-capped on both sides).
- A stateless GET/PUT pair lets the server be a 100-line Python
  stdlib script with no framework dependencies.

### Endpoints

```
GET  /v1/vault/{device}    Authorization: Bearer <token>
        → 200 application/octet-stream + the bytes of vault.hpv
        → 404 if no blob exists yet for that device
        → 401 on auth failure

PUT  /v1/vault/{device}    Authorization: Bearer <token>
                           Content-Type: application/octet-stream
                           body: raw vault.hpv bytes
        → 204 on success
        → 401 on auth failure
        → 413 if body > 16 MiB

GET  /v1/healthz           (no auth)
        → 200 "ok"
```

Device names are constrained server-side to `[A-Za-z0-9._-]{1,64}` so
that they can be used as filesystem path components without escaping.

Tokens are compared in constant time on the server (`hmac.compare_digest`).

### Conflict handling

There is no automatic merge. The `revision` field inside the encrypted
plaintext is a monotonic counter, intended for a future LWW merger.
Today the policy is: **last writer wins**. The TUI surfaces the
ambient `last_sync` timestamp so the user can see whether they're
working from a stale local copy.

### Why no WebSocket / push

The server is dumb on purpose. Push notifications would require the
server to know which device wants updates next, which means keeping
device state beyond an opaque blob name. We chose the smaller attack
surface.

## Build-time topology

```
engine/build.zig         emits:
  zig-out/lib/libhorizonpass_engine.a
  zig-out/include/horizonpass_engine.h

tui/build.rs             reads engine/zig-out/lib/, emits:
  cargo:rustc-link-search=native=…/engine/zig-out/lib
  cargo:rustc-link-lib=static=horizonpass_engine
  cargo:rustc-link-lib=dylib=c            (Linux only)

cargo build --release    emits:
  target/release/horizonpass              (single static-ish binary)

scripts/setup_vps.sh     emits, on the VPS:
  /usr/local/lib/horizonpass/sync_daemon.py
  /etc/systemd/system/horizonpass-sync.service
  /etc/nginx/sites-available/horizonpass
  /etc/horizonpass/token                  (mode 0600)
  /etc/horizonpass/tls/server.{pem,key}   (self-signed mode)

extension/native_host/install.sh emits, on the client:
  ~/.config/google-chrome/NativeMessagingHosts/com.horizonpass.host.json
  (and equivalents for Chromium, Brave, Edge)
```
