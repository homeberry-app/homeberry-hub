#!/bin/sh
# Reproducible ARM64 IoT Appliance Image Builder for Homeberry Hub.
#
# Takes a base Linux ARM64 OS image (e.g. Raspberry Pi OS Lite or Debian ARM64 .img)
# and injects the single headless `homeberry-hub` binary + hardened systemd unit so
# the device boots straight into a zero-touch Homeberry Hub appliance.
#
# Run on Linux (or inside a privileged Linux build container):
#   sudo ./packaging/appliance/build-pi-image.sh \
#       --base-image raspios-lite-arm64.img \
#       --binary target/aarch64-unknown-linux-gnu/release/homeberry-hub \
#       --output target/hub-packages/homeberry-hub-appliance-arm64.img
set -eu

BASE_IMG=""
HUB_BIN=""
OUT_IMG=""
HOSTNAME="homeberry-hub"

while [ "$#" -gt 0 ]; do
    case "$1" in
        --base-image) BASE_IMG="$2"; shift 2 ;;
        --binary)     HUB_BIN="$2"; shift 2 ;;
        --output)     OUT_IMG="$2"; shift 2 ;;
        --hostname)   HOSTNAME="$2"; shift 2 ;;
        *) echo "Unknown option: $1" >&2; exit 1 ;;
    esac
done

if [ -z "$BASE_IMG" ] || [ -z "$HUB_BIN" ] || [ -z "$OUT_IMG" ]; then
    echo "Usage: $0 --base-image BASE.img --binary homeberry-hub-arm64 --output OUT.img [--hostname NAME]" >&2
    exit 1
fi

if [ "$(uname -s)" != "Linux" ] || [ "$(id -u)" != "0" ]; then
    echo "Image customization requires Linux root (for losetup + mount)." >&2
    exit 1
fi

mkdir -p "$(dirname "$OUT_IMG")"
cp "$BASE_IMG" "$OUT_IMG"

LOOP_DEV=""
MNT_DIR=$(mktemp -d)
cleanup() {
    sync || true
    umount "$MNT_DIR" 2>/dev/null || true
    if [ -n "$LOOP_DEV" ]; then
        losetup -d "$LOOP_DEV" 2>/dev/null || true
    fi
    rmdir "$MNT_DIR" 2>/dev/null || true
}
trap cleanup EXIT HUP INT TERM

LOOP_DEV=$(losetup --find --show --partscan "$OUT_IMG")
# Partition 2 is standard rootfs on Raspberry Pi OS / Debian ARM64 images.
ROOT_PART="${LOOP_DEV}p2"
if [ ! -b "$ROOT_PART" ]; then
    ROOT_PART="${LOOP_DEV}p1"
fi
mount "$ROOT_PART" "$MNT_DIR"

echo "Injecting homeberry-hub binary and hardened appliance configuration..."
install -D -m 755 "$HUB_BIN" "$MNT_DIR/opt/prism-hub/homeberry-hub"
ln -sf /opt/prism-hub/homeberry-hub "$MNT_DIR/opt/prism-hub/prism-hub"
ln -sf /opt/prism-hub/homeberry-hub "$MNT_DIR/usr/local/bin/homeberry-hub"

mkdir -p "$MNT_DIR/opt/prism-hub/data"
chmod 700 "$MNT_DIR/opt/prism-hub/data"

printf '%s\n' "$HOSTNAME" > "$MNT_DIR/etc/hostname"

# First-boot unit ensures dedicated `prism-hub` system user owns /opt/prism-hub/data.
cat > "$MNT_DIR/etc/systemd/system/homeberry-hub-firstboot.service" <<'EOF'
[Unit]
Description=Homeberry Hub appliance first-boot setup
Before=prism-hub.service
ConditionPathExists=!/opt/prism-hub/.firstboot-done

[Service]
Type=oneshot
ExecStart=/bin/sh -c 'id -u prism-hub >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin prism-hub; mkdir -p /opt/prism-hub/data; chown -R prism-hub:prism-hub /opt/prism-hub; chmod 700 /opt/prism-hub/data; touch /opt/prism-hub/.firstboot-done'
RemainAfterExit=yes

[Install]
WantedBy=multi-user.target
EOF

cat > "$MNT_DIR/etc/systemd/system/prism-hub.service" <<'EOF'
[Unit]
Description=Homeberry Hub encrypted household appliance
After=network-online.target homeberry-hub-firstboot.service
Wants=network-online.target homeberry-hub-firstboot.service

[Service]
Type=simple
User=prism-hub
ExecStart=/opt/prism-hub/homeberry-hub serve-household /opt/prism-hub/data 127.0.0.1:8787
Restart=always
RestartSec=3
UMask=0077
NoNewPrivileges=yes
PrivateTmp=yes
ProtectSystem=strict
ProtectHome=yes
ReadWritePaths=/opt/prism-hub

[Install]
WantedBy=multi-user.target
EOF

mkdir -p "$MNT_DIR/etc/systemd/system/multi-user.target.wants"
ln -sf /etc/systemd/system/homeberry-hub-firstboot.service \
    "$MNT_DIR/etc/systemd/system/multi-user.target.wants/homeberry-hub-firstboot.service"
ln -sf /etc/systemd/system/prism-hub.service \
    "$MNT_DIR/etc/systemd/system/multi-user.target.wants/prism-hub.service"

echo "Appliance image ready: $OUT_IMG"
echo "Flash to SD/eMMC and boot — Homeberry on iPhone/iPad/Mac will auto-discover it on your Wi-Fi."
