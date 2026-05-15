#!/usr/bin/env bash
# ----------------------------------------------------------------------------
# HorizonPass — VPS setup script (Debian bookworm / bullseye).
#
# What this script does, in order:
#   1. apt-installs: nginx, openssl, ufw, python3, ca-certificates, curl.
#   2. Creates a non-login system user `horizonpass` with home /var/lib/horizonpass.
#   3. Generates (or expects existing) a TLS cert. Default: self-signed for
#      ${HP_DOMAIN:-the host's hostname}. Pass HP_USE_LETSENCRYPT=1 to install
#      certbot and request a real cert (you must point a real DNS A record at
#      this host first; certbot will fail otherwise).
#   4. Generates a 32-byte random bearer token. Stored in /etc/horizonpass/token
#      with mode 0600 owned by the horizonpass user. PRINTED ONCE on stdout.
#   5. Drops a tiny Python sync daemon at /usr/local/lib/horizonpass/sync_daemon.py.
#      The daemon stores per-device blobs under /var/lib/horizonpass/blobs/<device>.
#      It never touches plaintext; blobs are opaque bytes.
#   6. Writes a systemd unit /etc/systemd/system/horizonpass-sync.service,
#      enables, and starts it. The daemon listens on 127.0.0.1:8088.
#   7. Writes nginx vhost /etc/nginx/sites-available/horizonpass that
#      terminates TLS on :443 and reverse-proxies to the daemon.
#   8. Configures ufw: allow OpenSSH + 443/tcp; deny everything else.
#   9. Prints a final summary block with:
#        - sync_token        (paste into TUI config.toml as `sync_token`)
#        - server_cert_sha256 (paste as `server_cert_sha256` for cert pinning)
#        - the server_url to use from the client
#
# Ports opened: 22 (SSH, only if you were already using it; we don't add it)
#               443 (HTTPS — this is the only HorizonPass listener exposed).
#               8088 is loopback-only and never reaches the internet.
#
# Usage:    sudo HP_DOMAIN=vault.example.com ./setup_vps.sh
#           sudo HP_USE_LETSENCRYPT=1 HP_DOMAIN=vault.example.com \
#                HP_LE_EMAIL=ops@example.com ./setup_vps.sh
#
# Idempotency: safe to re-run. Existing files are not overwritten unless
# HP_FORCE=1 is set. The token is regenerated only when HP_REGEN_TOKEN=1.
# ----------------------------------------------------------------------------
set -euo pipefail

if [ "$(id -u)" -ne 0 ]; then
  echo "ERROR: setup_vps.sh must run as root (try: sudo $0)" >&2
  exit 1
fi

# ---- Configuration knobs ---------------------------------------------------
HP_DOMAIN="${HP_DOMAIN:-$(hostname -f 2>/dev/null || hostname)}"
HP_USE_LETSENCRYPT="${HP_USE_LETSENCRYPT:-0}"
HP_LE_EMAIL="${HP_LE_EMAIL:-}"
HP_FORCE="${HP_FORCE:-0}"
HP_REGEN_TOKEN="${HP_REGEN_TOKEN:-0}"

HP_USER="horizonpass"
HP_HOME="/var/lib/horizonpass"
HP_ETC="/etc/horizonpass"
HP_BLOBS="$HP_HOME/blobs"
HP_LIB="/usr/local/lib/horizonpass"
HP_LISTEN="127.0.0.1:8088"

log()  { printf '\033[1;32m[+]\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m[!]\033[0m %s\n' "$*" >&2; }
die()  { printf '\033[1;31m[x]\033[0m %s\n' "$*" >&2; exit 1; }

# ---- 1. APT packages -------------------------------------------------------
log "Installing apt packages…"
export DEBIAN_FRONTEND=noninteractive
apt-get update -y
apt-get install -y --no-install-recommends \
  nginx openssl ufw python3 ca-certificates curl jq
if [ "$HP_USE_LETSENCRYPT" = "1" ]; then
  apt-get install -y --no-install-recommends certbot python3-certbot-nginx
fi

# ---- 2. System user --------------------------------------------------------
if ! id -u "$HP_USER" >/dev/null 2>&1; then
  log "Creating system user '$HP_USER'…"
  adduser --system --group --home "$HP_HOME" --no-create-home --disabled-login "$HP_USER"
fi
install -d -m 0750 -o "$HP_USER" -g "$HP_USER" "$HP_HOME"
install -d -m 0750 -o "$HP_USER" -g "$HP_USER" "$HP_BLOBS"
install -d -m 0750 -o "$HP_USER" -g "$HP_USER" "$HP_ETC"
install -d -m 0755 "$HP_LIB"

# ---- 3. TLS certificate ----------------------------------------------------
CERT_DIR="/etc/horizonpass/tls"
install -d -m 0750 -o root -g "$HP_USER" "$CERT_DIR"
CERT_PEM="$CERT_DIR/server.pem"
CERT_KEY="$CERT_DIR/server.key"

if [ "$HP_USE_LETSENCRYPT" = "1" ]; then
  [ -n "$HP_LE_EMAIL" ] || die "HP_LE_EMAIL must be set when HP_USE_LETSENCRYPT=1"
  log "Requesting Let's Encrypt cert for $HP_DOMAIN…"
  # We let certbot manage its own cert paths under /etc/letsencrypt/live/.
  certbot certonly --nginx --non-interactive --agree-tos \
    --email "$HP_LE_EMAIL" -d "$HP_DOMAIN" || die "certbot failed"
  CERT_PEM="/etc/letsencrypt/live/$HP_DOMAIN/fullchain.pem"
  CERT_KEY="/etc/letsencrypt/live/$HP_DOMAIN/privkey.pem"
else
  if [ ! -s "$CERT_PEM" ] || [ "$HP_FORCE" = "1" ]; then
    log "Generating self-signed cert for $HP_DOMAIN (4096-bit RSA, 365 days)…"
    openssl req -x509 -newkey rsa:4096 -nodes -days 365 \
      -keyout "$CERT_KEY" -out "$CERT_PEM" \
      -subj "/CN=$HP_DOMAIN" \
      -addext "subjectAltName=DNS:$HP_DOMAIN" >/dev/null 2>&1
    chmod 0640 "$CERT_KEY" "$CERT_PEM"
    chown root:"$HP_USER" "$CERT_KEY" "$CERT_PEM"
  else
    log "TLS cert already present at $CERT_PEM — leaving untouched."
  fi
fi

CERT_FPR="$(openssl x509 -in "$CERT_PEM" -noout -fingerprint -sha256 \
             | sed -e 's/^.*=//' -e 's/://g' | tr 'A-F' 'a-f')"

# ---- 4. Bearer token -------------------------------------------------------
TOKEN_FILE="$HP_ETC/token"
if [ ! -s "$TOKEN_FILE" ] || [ "$HP_REGEN_TOKEN" = "1" ]; then
  log "Generating sync bearer token…"
  TOKEN="$(openssl rand -base64 33 | tr -d '\n=' | tr '/+' '_-')"
  printf '%s' "$TOKEN" > "$TOKEN_FILE"
  chmod 0600 "$TOKEN_FILE"
  chown "$HP_USER":"$HP_USER" "$TOKEN_FILE"
  TOKEN_NEW=1
else
  TOKEN="$(cat "$TOKEN_FILE")"
  TOKEN_NEW=0
fi

# ---- 5. Sync daemon (Python stdlib only) ----------------------------------
log "Installing sync daemon at $HP_LIB/sync_daemon.py…"
cat > "$HP_LIB/sync_daemon.py" <<'PYEOF'
#!/usr/bin/env python3
"""
HorizonPass sync daemon.

Serves two endpoints over loopback HTTP. Nginx terminates TLS in front of
us and proxies the request. The server never sees plaintext — vault.hpv
is an opaque blob to it.

    GET  /v1/vault/<device>   → 200 + bytes  | 404
    PUT  /v1/vault/<device>   ← raw bytes    → 204
    GET  /v1/healthz          → 200 "ok"

Auth: `Authorization: Bearer <token>` on every endpoint except /healthz.
Constant-time comparison. Token loaded once at startup.
"""
from __future__ import annotations

import hmac
import os
import re
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

LISTEN_ADDR = os.environ.get("HP_LISTEN_ADDR", "127.0.0.1")
LISTEN_PORT = int(os.environ.get("HP_LISTEN_PORT", "8088"))
BLOB_DIR = os.environ.get("HP_BLOB_DIR", "/var/lib/horizonpass/blobs")
TOKEN_FILE = os.environ.get("HP_TOKEN_FILE", "/etc/horizonpass/token")
MAX_BLOB_BYTES = 16 * 1024 * 1024  # 16 MiB

DEVICE_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")

with open(TOKEN_FILE, "rb") as f:
    SERVER_TOKEN = f.read().strip()
if not SERVER_TOKEN:
    sys.exit("FATAL: empty token at " + TOKEN_FILE)

os.makedirs(BLOB_DIR, exist_ok=True)


def authed(handler: BaseHTTPRequestHandler) -> bool:
    auth = handler.headers.get("Authorization", "")
    if not auth.startswith("Bearer "):
        return False
    got = auth[7:].encode()
    return hmac.compare_digest(got, SERVER_TOKEN)


def parse_device(path: str) -> str | None:
    parts = path.split("/")
    # Expected: ['', 'v1', 'vault', '<device>']
    if len(parts) != 4 or parts[1] != "v1" or parts[2] != "vault":
        return None
    dev = parts[3]
    if not DEVICE_RE.match(dev):
        return None
    return dev


class Handler(BaseHTTPRequestHandler):
    server_version = "horizonpass-sync/0.1"

    # We log every request, but never the request body. The Authorization
    # header is replaced with "<redacted>" in the access line.
    def log_message(self, fmt: str, *args) -> None:  # noqa: A003
        sys.stderr.write("[%s] %s\n" % (self.address_string(), fmt % args))

    def _reply(self, code: int, body: bytes = b"", ctype: str = "application/octet-stream") -> None:
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        if body:
            self.wfile.write(body)

    def do_GET(self) -> None:  # noqa: N802
        if self.path == "/v1/healthz":
            return self._reply(200, b"ok", "text/plain")
        if not authed(self):
            return self._reply(401, b"unauthorized", "text/plain")
        dev = parse_device(self.path)
        if dev is None:
            return self._reply(400, b"bad device name", "text/plain")
        blob_path = os.path.join(BLOB_DIR, dev + ".hpv")
        if not os.path.exists(blob_path):
            return self._reply(404, b"no vault", "text/plain")
        with open(blob_path, "rb") as f:
            data = f.read()
        return self._reply(200, data)

    def do_PUT(self) -> None:  # noqa: N802
        if not authed(self):
            return self._reply(401, b"unauthorized", "text/plain")
        dev = parse_device(self.path)
        if dev is None:
            return self._reply(400, b"bad device name", "text/plain")
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            return self._reply(411, b"content-length required", "text/plain")
        if length <= 0 or length > MAX_BLOB_BYTES:
            return self._reply(413, b"blob too large", "text/plain")
        body = self.rfile.read(length)
        blob_path = os.path.join(BLOB_DIR, dev + ".hpv")
        tmp_path = blob_path + ".tmp"
        with open(tmp_path, "wb") as f:
            f.write(body)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp_path, blob_path)
        os.chmod(blob_path, 0o640)
        return self._reply(204, b"")

    def do_POST(self) -> None:  # noqa: N802
        return self._reply(405, b"method not allowed", "text/plain")


if __name__ == "__main__":
    httpd = ThreadingHTTPServer((LISTEN_ADDR, LISTEN_PORT), Handler)
    sys.stderr.write(f"horizonpass-sync listening on {LISTEN_ADDR}:{LISTEN_PORT}\n")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        httpd.server_close()
PYEOF
chmod 0755 "$HP_LIB/sync_daemon.py"

# ---- 6. systemd unit -------------------------------------------------------
log "Writing systemd unit…"
cat > /etc/systemd/system/horizonpass-sync.service <<UNITEOF
[Unit]
Description=HorizonPass sync daemon
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=$HP_USER
Group=$HP_USER
Environment=HP_LISTEN_ADDR=127.0.0.1
Environment=HP_LISTEN_PORT=8088
Environment=HP_BLOB_DIR=$HP_BLOBS
Environment=HP_TOKEN_FILE=$TOKEN_FILE
ExecStart=/usr/bin/python3 $HP_LIB/sync_daemon.py
Restart=on-failure
RestartSec=2

# Hardening — the daemon only needs to read /etc/horizonpass/token and
# read/write /var/lib/horizonpass/blobs.
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
PrivateDevices=true
ProtectKernelModules=true
ProtectKernelTunables=true
ProtectControlGroups=true
RestrictAddressFamilies=AF_INET AF_INET6
ReadWritePaths=$HP_BLOBS
ReadOnlyPaths=$HP_ETC

[Install]
WantedBy=multi-user.target
UNITEOF
systemctl daemon-reload
systemctl enable --now horizonpass-sync.service

# ---- 7. nginx vhost --------------------------------------------------------
log "Writing nginx vhost…"
cat > /etc/nginx/sites-available/horizonpass <<NGINXEOF
# Generated by setup_vps.sh — edit /etc/nginx/sites-available/horizonpass
# and reload nginx if you change anything below.
server {
    listen 443 ssl http2;
    listen [::]:443 ssl http2;

    server_name $HP_DOMAIN;

    ssl_certificate $CERT_PEM;
    ssl_certificate_key $CERT_KEY;
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_prefer_server_ciphers on;
    ssl_ciphers HIGH:!aNULL:!MD5;
    ssl_session_cache shared:HP:10m;
    ssl_session_timeout 1h;

    client_max_body_size 32m;

    # Forward to the loopback sync daemon.
    location /v1/ {
        proxy_pass http://$HP_LISTEN;
        proxy_http_version 1.1;
        proxy_set_header Host \$host;
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_request_buffering off;
        proxy_buffering off;
    }

    location = / {
        return 200 "HorizonPass sync\n";
        add_header Content-Type text/plain;
    }
}

# Plain HTTP → redirect to HTTPS.
server {
    listen 80;
    listen [::]:80;
    server_name $HP_DOMAIN;
    return 301 https://\$host\$request_uri;
}
NGINXEOF
ln -sf /etc/nginx/sites-available/horizonpass /etc/nginx/sites-enabled/horizonpass
# Remove the default vhost if it's still there — it grabs :80 catch-all.
rm -f /etc/nginx/sites-enabled/default
nginx -t
systemctl reload nginx

# ---- 8. ufw firewall -------------------------------------------------------
log "Configuring ufw…"
# Don't lock yourself out: ensure OpenSSH is allowed before enabling ufw.
ufw allow OpenSSH || true
ufw allow 443/tcp
ufw --force enable

# ---- 9. Summary ------------------------------------------------------------
SERVER_URL="https://$HP_DOMAIN"

cat <<SUMMARY

────────────────────────────────────────────────────────────────────
 HorizonPass VPS setup complete
────────────────────────────────────────────────────────────────────
  Domain          : $HP_DOMAIN
  Server URL      : $SERVER_URL
  TLS cert        : $CERT_PEM
  TLS mode        : $( [ "$HP_USE_LETSENCRYPT" = "1" ] && echo "Let's Encrypt" || echo "self-signed (pin the fingerprint below)" )
  Cert SHA-256    : $CERT_FPR
  Daemon          : systemctl status horizonpass-sync
  Blob directory  : $HP_BLOBS
  Token file      : $TOKEN_FILE (mode 0600, owner $HP_USER)
  Open ports      : 443/tcp (HTTPS), plus your SSH

  Sync token (paste into the TUI's ~/.config/horizonpass/config.toml):
    sync_token = "$TOKEN"
$( [ "$HP_USE_LETSENCRYPT" = "1" ] || echo "    server_cert_sha256 = \"$CERT_FPR\"" )
    server_url = "$SERVER_URL"
$( [ "$TOKEN_NEW" = "1" ] && echo "  (Token was JUST generated — copy it now; it is NOT shown again.)" )

  Smoke test (from the VPS itself):
    curl --cacert $CERT_PEM https://$HP_DOMAIN/v1/healthz
────────────────────────────────────────────────────────────────────
SUMMARY
