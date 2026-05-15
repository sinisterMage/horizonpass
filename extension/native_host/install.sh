#!/usr/bin/env bash
# Installs the HorizonPass Native Messaging host manifest for Chrome and
# Chromium-derived browsers (Brave, Edge) on Linux, macOS, and Windows.
#
# Usage:  ./install.sh <extension-id>
#
# Where <extension-id> is the 32-char ID Chrome shows on chrome://extensions
# after you load the extension unpacked.
set -euo pipefail

EXT_ID="${1:-}"
if [ -z "$EXT_ID" ]; then
  echo "Usage: $0 <extension-id>"
  echo "  Find the ID at chrome://extensions after loading the unpacked extension."
  exit 1
fi

HERE="$(cd "$(dirname "$0")" && pwd)"
HOST_BIN="$HERE/horizonpass-nm-host"
chmod +x "$HOST_BIN"

# Write the rendered manifest into a temp file we can hardlink.
TMP="$(mktemp)"
trap 'rm -f "$TMP"' EXIT
sed -e "s|PLACEHOLDER_REPLACE_WITH_ABSOLUTE_PATH_TO/horizonpass-nm-host|$HOST_BIN|g" \
    -e "s|PLACEHOLDER_EXTENSION_ID|$EXT_ID|g" \
    "$HERE/com.horizonpass.host.json" > "$TMP"

case "$(uname -s)" in
  Linux)
    DEST_DIRS=(
      "$HOME/.config/google-chrome/NativeMessagingHosts"
      "$HOME/.config/chromium/NativeMessagingHosts"
      "$HOME/.config/BraveSoftware/Brave-Browser/NativeMessagingHosts"
      "$HOME/.config/microsoft-edge/NativeMessagingHosts"
    )
    ;;
  Darwin)
    DEST_DIRS=(
      "$HOME/Library/Application Support/Google/Chrome/NativeMessagingHosts"
      "$HOME/Library/Application Support/Chromium/NativeMessagingHosts"
      "$HOME/Library/Application Support/BraveSoftware/Brave-Browser/NativeMessagingHosts"
    )
    ;;
  *)
    echo "Unsupported OS: $(uname -s). On Windows, write the manifest to the registry."
    exit 2
    ;;
esac

for d in "${DEST_DIRS[@]}"; do
  mkdir -p "$d"
  cp "$TMP" "$d/com.horizonpass.host.json"
  echo "Installed: $d/com.horizonpass.host.json"
done

echo
echo "Host binary: $HOST_BIN"
echo "Extension ID allow-listed: $EXT_ID"
