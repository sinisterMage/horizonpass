# HorizonPass

A self-hosted, security-first password manager.

- **Crypto engine** in Zig 0.15.2 (Argon2id + AES-256-GCM, no third-party crypto).
- **TUI client** in Rust + Ratatui.
- **Chromium browser extension** (Manifest V3) for autofill via Native Messaging.
- **VPS sync server** delivered as a single Debian setup script (no Docker).

The server never sees plaintext. Master password and derived keys never leave
the local machine. See [`ARCHITECTURE.md`](./ARCHITECTURE.md) for the trust
model, vault file format, and FFI contract.

```
┌──────────────────┐                                  ┌──────────────────┐
│ Chromium tab     │  Native Messaging (stdio JSON)   │ horizonpass      │
│ (popup + content)│  ────────────────────────────►   │   nm-host        │
└──────────────────┘                                  │   (Rust)         │
                                                      └────────┬─────────┘
                                                               │ FFI (C ABI)
                                                               ▼
                                                      ┌──────────────────┐
                                                      │ engine (Zig)     │
                                                      │ Argon2id + GCM   │
                                                      └────────┬─────────┘
                                                               │
                                                               ▼
                                                      ┌──────────────────┐
                                                      │ vault.hpv on disk│
                                                      └────────┬─────────┘
                                                               │ HTTPS PUT/GET
                                                               ▼
                                                      ┌──────────────────┐
                                                      │ VPS sync daemon  │
                                                      │ (opaque blobs)   │
                                                      └──────────────────┘
```

## Repository layout

```
engine/       Zig 0.15.2 crypto engine (build.zig, src/, include/)
tui/          Rust crate — Ratatui TUI, FFI bindings, sync client, nm-host
extension/    Chromium MV3 extension + Native Messaging host wrapper
scripts/      setup_vps.sh — one-shot Debian server installer
README.md     this file
ARCHITECTURE.md
```

## Build

Build the Zig engine **first** — the Rust crate links against the static
library it produces.

```bash
# 1. Crypto engine.
cd engine
zig build              # zig-out/lib/libhorizonpass_engine.a
zig build test         # in-source unit tests

# 2. Rust TUI (links the .a from step 1).
cd ../tui
cargo build --release  # target/release/horizonpass

# 3. Install the TUI binary somewhere on $PATH.
install -m 0755 target/release/horizonpass ~/.local/bin/horizonpass
```

Requirements:

| Component        | Tooling                                       |
| ---------------- | --------------------------------------------- |
| Zig engine       | Zig **0.15.2** (no other version supported)   |
| Rust TUI         | Rust 1.75+ (uses edition 2021), `cc` linker   |
| VPS script       | Debian bookworm / bullseye + root             |
| Browser ext.     | Chrome / Chromium 120+ (Brave & Edge also OK) |

## First-run setup

### 1. Initialize a local vault

```bash
horizonpass init                 # prompts for a master password
```

This creates `~/.local/share/horizonpass/vault.hpv` — a JSON envelope around
an AES-256-GCM ciphertext. The master password is never written anywhere.

### 2. Stand up the VPS

On any **fresh Debian bookworm or bullseye** host you own, as root:

```bash
scp scripts/setup_vps.sh root@your.vps:/root/
ssh root@your.vps "HP_DOMAIN=vault.example.com bash /root/setup_vps.sh"
```

For a real Let's Encrypt cert (recommended once the DNS A-record is in
place):

```bash
ssh root@your.vps "HP_USE_LETSENCRYPT=1 HP_DOMAIN=vault.example.com \
                   HP_LE_EMAIL=you@example.com bash /root/setup_vps.sh"
```

The script prints a one-time summary that includes:

- a 256-bit bearer token (paste into the TUI config as `sync_token`),
- the server's TLS cert SHA-256 fingerprint (paste as
  `server_cert_sha256` if you used the self-signed mode),
- the canonical `server_url` to use.

### 3. Configure the TUI to sync

Edit `~/.config/horizonpass/config.toml` (created automatically on first
run with sane defaults):

```toml
server_url          = "https://vault.example.com"
device_name         = "laptop-1"          # any stable string
sync_interval_secs  = 300                  # currently informational
sync_token          = "PASTE-FROM-VPS-OUTPUT"
server_cert_sha256  = ""                   # only for self-signed setups
```

Push / pull:

```bash
horizonpass sync push       # encrypted blob → VPS
horizonpass sync pull       # encrypted blob ← VPS
```

The same two operations are available inside the TUI (`s` and `p`).

### 4. Load the Chromium extension

```bash
# In Chrome / Chromium:
#   1. Open chrome://extensions
#   2. Enable "Developer mode" (top right).
#   3. Click "Load unpacked" and select extension/ from this repo.
#   4. Copy the 32-char extension ID shown in the card.
```

Wire the Native Messaging host so the extension can reach the local vault:

```bash
cd extension/native_host
./install.sh <THE-EXTENSION-ID>
```

This writes `com.horizonpass.host.json` into your browser's
`NativeMessagingHosts` directory, pointing at the
`extension/native_host/horizonpass-nm-host` shell wrapper.

The wrapper looks for the TUI binary at `$HOME/.local/bin/horizonpass`
first, then `$PATH`. Set `HORIZONPASS_BIN` in your shell environment to
override.

## Usage

### TUI

| Key           | Action                                          |
| ------------- | ----------------------------------------------- |
| `?`           | toggle help overlay                             |
| `/`           | focus search (`Esc` to leave search)            |
| `j` / `↓`     | next entry                                      |
| `k` / `↑`     | previous entry                                  |
| `g` / `G`     | top / bottom of list                            |
| `Enter`       | open entry detail                               |
| `a`           | add a new entry                                 |
| `e`           | edit selected entry                             |
| `d` then `y`  | delete selected entry (confirm with `y` / `n`)  |
| `s`           | push encrypted vault to the VPS                 |
| `p`           | pull encrypted vault from the VPS               |
| `Tab`         | (edit form) next field                          |
| `Ctrl-S`      | (edit form) save                                |
| `Esc`         | (edit form / detail) discard / back             |
| `q`           | quit (from the list)                            |
| `Ctrl-C`      | quit immediately, from any screen               |

Press `?` at any time inside the list or detail screens for the same
table.

### Browser extension

1. Click the HorizonPass toolbar icon, enter your master password, click
   **Unlock**. Unlock state lives in the background service worker
   only — never `localStorage` or `chrome.storage`.
2. Visit a site with a login form. A small green **HP** badge appears
   on the password field.
3. Click the badge → a list of matching entries (by domain) appears →
   click one to auto-fill both username and password.
4. Click **Lock** in the popup (or close all popup interactions long
   enough for Chrome to GC the service worker) to drop the unlocked
   state.

Auto-fill is **never** triggered without a click. This is by design —
silent-fill is a known phishing vector.

## Verifying the install

```bash
horizonpass --version
horizonpass --help

# Smoke-test sync against the VPS:
curl --cacert /path/to/server.pem https://vault.example.com/v1/healthz
```

## Out of scope

This release intentionally does not include: Firefox extension, mobile
clients, TOTP/2FA, password generator (the function is stubbed for a
future release), or any non-self-hosted cloud sync.

## License

MIT OR Apache-2.0
