#!/bin/sh
# Universal one-line installer for Homeberry Hub (macOS, Linux, Raspberry Pi, ARM64 IoT).
# Downloads the checksum-verified prebuilt native binary — no Docker or Rust toolchain required.
#
# Usage:
#   curl -fsSL https://github.com/homeberry-app/homeberry-hub/releases/latest/download/install.sh | sh
#   curl -fsSL ... | sh -s -- --system
set -eu

REPO="homeberry-app/homeberry-hub"
MANIFEST_URL="${HOMEBERRY_UPDATE_URL:-https://github.com/${REPO}/releases/latest/download/manifest.json}"
if [ -n "${HOMEBERRY_HUB_VERSION:-}" ]; then
    MANIFEST_URL="https://github.com/${REPO}/releases/download/${HOMEBERRY_HUB_VERSION}/manifest.json"
fi

OS=$(uname -s)
ARCH=$(uname -m)

case "${OS}:${ARCH}" in
    Darwin:arm64|Darwin:aarch64) TARGET="aarch64-apple-darwin" ;;
    Darwin:x86_64)               TARGET="x86_64-apple-darwin" ;;
    Linux:x86_64|Linux:amd64)    TARGET="x86_64-unknown-linux-gnu" ;;
    Linux:aarch64|Linux:arm64)   TARGET="aarch64-unknown-linux-gnu" ;;
    *)
        echo "Unsupported platform: ${OS} (${ARCH})" >&2
        exit 1
        ;;
esac

if ! command -v curl >/dev/null 2>&1; then
    echo "curl is required to install Homeberry Hub." >&2
    exit 1
fi

sha256_file() {
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$1" | awk '{print $1}'
    elif command -v shasum >/dev/null 2>&1; then
        shasum -a 256 "$1" | awk '{print $1}'
    else
        echo "sha256sum or shasum is required to verify download integrity." >&2
        exit 1
    fi
}

TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT HUP INT TERM

echo "Fetching Homeberry Hub release manifest for ${TARGET}..."
curl -fsSL "$MANIFEST_URL" -o "$TMP/manifest.json"

# Parse target URL and expected SHA-256 without requiring jq.
ASSET_INFO=$(TARGET="$TARGET" MANIFEST="$TMP/manifest.json" python3 - <<'PY' 2>/dev/null || true
import json, os
with open(os.environ["MANIFEST"]) as f:
    m = json.load(f)
t = m.get("targets", {}).get(os.environ["TARGET"])
if t and t.get("url") and t.get("sha256"):
    print(t["url"])
    print(t["sha256"])
PY
)

if [ -z "$ASSET_INFO" ]; then
    # Fallback POSIX awk parser when python3 is absent (minimal IoT images).
    URL=$(awk -v tgt="\"${TARGET}\"" '
        $0 ~ tgt { in_tgt=1 }
        in_tgt && /"url"/ { gsub(/.*"url"[[:space:]]*:[[:space:]]*"|".*/, ""); print; exit }
    ' "$TMP/manifest.json")
    EXPECTED_SHA=$(awk -v tgt="\"${TARGET}\"" '
        $0 ~ tgt { in_tgt=1 }
        in_tgt && /"sha256"/ { gsub(/.*"sha256"[[:space:]]*:[[:space:]]*"|".*/, ""); print; exit }
    ' "$TMP/manifest.json")
else
    URL=$(printf '%s\n' "$ASSET_INFO" | sed -n '1p')
    EXPECTED_SHA=$(printf '%s\n' "$ASSET_INFO" | sed -n '2p')
fi

if [ -z "${URL:-}" ] || [ -z "${EXPECTED_SHA:-}" ]; then
    echo "No prebuilt release found for ${TARGET} in ${MANIFEST_URL}." >&2
    exit 1
fi

ARCHIVE="$TMP/homeberry-hub.tar.gz"
echo "Downloading ${URL}..."
curl -fsSL "$URL" -o "$ARCHIVE"

ACTUAL_SHA=$(sha256_file "$ARCHIVE")
if [ "$ACTUAL_SHA" != "$EXPECTED_SHA" ]; then
    echo "SHA-256 verification failed! Expected ${EXPECTED_SHA}, got ${ACTUAL_SHA}." >&2
    exit 1
fi
echo "Checksum verified (${ACTUAL_SHA})."

tar -xzf "$ARCHIVE" -C "$TMP"
BIN="$TMP/homeberry-hub"
chmod 755 "$BIN"

# Default to --system on Linux when invoked as root; forward any extra flags from caller.
if [ "$OS" = "Linux" ] && [ "$(id -u)" = "0" ]; then
    HAS_SYS=0
    for arg in "$@"; do
        [ "$arg" = "--system" ] && HAS_SYS=1
    done
    if [ "$HAS_SYS" -eq 0 ]; then
        "$BIN" install --system "$@"
    else
        "$BIN" install "$@"
    fi
else
    "$BIN" install "$@"
fi
