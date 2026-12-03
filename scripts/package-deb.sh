#!/bin/sh
# Build a native .deb package for Debian, Ubuntu, and Raspberry Pi OS (amd64 / arm64).
# Requires only standard `ar` and `tar` (or `dpkg-deb` when available).
set -eu

cd "$(dirname "$0")/.."

VERSION=$(sed -n 's/^version = "\([^"]*\)"/\1/p' Cargo.toml | head -n 1)
TARGET="${1:-x86_64-unknown-linux-gnu}"
HUB_BIN="${2:-target/${TARGET}/release/homeberry-hub}"

case "$TARGET" in
    x86_64-*) DEB_ARCH="amd64" ;;
    aarch64-*) DEB_ARCH="arm64" ;;
    *) echo "Unsupported Debian target: $TARGET" >&2; exit 1 ;;
esac

if [ ! -f "$HUB_BIN" ]; then
    echo "Hub binary not found at $HUB_BIN; build it first with cargo build --release --locked --target $TARGET" >&2
    exit 1
fi

OUT_DIR="target/hub-packages"
mkdir -p "$OUT_DIR"
DEB_PATH="$OUT_DIR/homeberry-hub_${VERSION}_${DEB_ARCH}.deb"

STAGE=$(mktemp -d)
trap 'rm -rf "$STAGE"' EXIT HUP INT TERM

ROOT="$STAGE/root"
mkdir -p "$ROOT/usr/bin" "$ROOT/lib/systemd/system" "$ROOT/DEBIAN"

cp "$HUB_BIN" "$ROOT/usr/bin/homeberry-hub"
chmod 755 "$ROOT/usr/bin/homeberry-hub"
ln -s homeberry-hub "$ROOT/usr/bin/prism-hub"

cat > "$ROOT/lib/systemd/system/prism-hub.service" <<'EOF'
[Unit]
Description=Homeberry Hub encrypted household service
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=prism-hub
ExecStart=/usr/bin/homeberry-hub serve-household /var/lib/homeberry-hub 127.0.0.1:8787
Restart=on-failure
RestartSec=3
UMask=0077
NoNewPrivileges=yes
PrivateTmp=yes
ProtectSystem=strict
ProtectHome=yes
ReadWritePaths=/var/lib/homeberry-hub

[Install]
WantedBy=multi-user.target
EOF
chmod 644 "$ROOT/lib/systemd/system/prism-hub.service"

cat > "$ROOT/DEBIAN/control" <<EOF
Package: homeberry-hub
Version: ${VERSION}
Section: utils
Priority: optional
Architecture: ${DEB_ARCH}
Maintainer: Homeberry <support@homeberry.app>
Homepage: https://homeberry.app
Description: Self-hosted, zero-knowledge household sync and backup hub for Homeberry
 Homeberry Hub is a single-binary Rust server providing encrypted backups,
 household sync relay, live presence, and a LAN-accessible PWA dashboard.
EOF

cat > "$ROOT/DEBIAN/postinst" <<'EOF'
#!/bin/sh
set -eu
if ! id -u prism-hub >/dev/null 2>&1; then
    useradd --system --no-create-home --shell /usr/sbin/nologin prism-hub
fi
mkdir -p /var/lib/homeberry-hub
chown -R prism-hub:prism-hub /var/lib/homeberry-hub
chmod 700 /var/lib/homeberry-hub
if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
    systemctl daemon-reload
    systemctl enable prism-hub.service
    systemctl restart prism-hub.service
fi
echo "Homeberry Hub installed and running."
echo "Local dashboard (PWA): http://127.0.0.1:8787/"
echo "Run 'homeberry-hub info --system' to see your LAN HTTPS URL."
EOF
chmod 755 "$ROOT/DEBIAN/postinst"

cat > "$ROOT/DEBIAN/prerm" <<'EOF'
#!/bin/sh
set -eu
if [ "${1:-}" = "remove" ] && command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
    systemctl disable --now prism-hub.service || true
fi
EOF
chmod 755 "$ROOT/DEBIAN/prerm"

if command -v dpkg-deb >/dev/null 2>&1; then
    dpkg-deb --root-owner-group --build "$ROOT" "$DEB_PATH" >/dev/null
else
    # Portable .deb builder using standard ar + tar (works on macOS and Linux CI).
    echo "2.0" > "$STAGE/debian-binary"
    (cd "$ROOT/DEBIAN" && tar -czf "$STAGE/control.tar.gz" .)
    (cd "$ROOT" && tar --exclude='./DEBIAN' -czf "$STAGE/data.tar.gz" .)
    rm -f "$DEB_PATH"
    ABS_DEB="$(pwd)/$DEB_PATH"
    if [ "$(uname -s)" = "Darwin" ]; then
        (cd "$STAGE" && ar -rcS "$ABS_DEB" debian-binary control.tar.gz data.tar.gz)
    else
        (cd "$STAGE" && ar rc "$ABS_DEB" debian-binary control.tar.gz data.tar.gz)
    fi
fi

shasum -a 256 "$DEB_PATH"
echo "Built: $DEB_PATH"
