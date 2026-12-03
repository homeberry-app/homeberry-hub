# Homeberry Hub — IoT Hardware Appliance Kit

Because `homeberry-hub` is a single headless Rust binary with zero GUI, Docker, Node, or Python dependencies (~10–15 MB binary, ~20 MB idle RAM), turning any Raspberry Pi, Compute Module, ARM64 SBC, or mini-PC into a dedicated plug-and-play **Homeberry Hub appliance** requires only the binary and one hardened `systemd` unit.

## Zero-Touch Consumer Experience

1. Plug the Hub into power and Ethernet (on your home router).
2. `systemd` starts `homeberry-hub` on boot and advertises `_prism-hub._tcp.local.` and `_https._tcp.local.` over mDNS/Bonjour.
3. Open **Homeberry → Settings → Homeberry Hub** on your iPhone, iPad, or Mac on the same Wi-Fi.
4. Tap your discovered Hub to claim it (no SSH, no terminal, no browser required).
5. Optional: Set a dashboard password to access the embedded **Web Dashboard PWA** over LAN HTTPS (`https://<hub-ip>:8789/`) and apply one-click SHA-256 verified OTA updates.

---

## Option A: Cloud-Init (Raspberry Pi Imager, Ubuntu Server ARM64, Proxmox VM)

Drop [`cloud-init/user-data.yaml`](cloud-init/user-data.yaml) into your Raspberry Pi Imager / Proxmox / cloud-init boot partition. On first boot it:
- Installs the checksum-verified `aarch64` or `x86_64` native binary
- Enables mDNS (`avahi-daemon`) and locks `ufw` to LAN TLS (`8789/tcp`) + mDNS (`5353/udp`) + SSH
- Starts the hardened `prism-hub.service` automatically

## Option B: Pre-Baked Flashable `.img` (`build-pi-image.sh`)

To manufacture or pre-flash SD cards / eMMC modules with zero internet access required on first boot:

```sh
# 1. Cross-compile or download the ARM64 binary:
cargo build --release --locked --target aarch64-unknown-linux-gnu

# 2. Inject into a base Raspberry Pi OS Lite / Debian ARM64 image (on Linux):
sudo ./packaging/appliance/build-pi-image.sh \
  --base-image 2026-raspios-bookworm-arm64-lite.img \
  --binary target/aarch64-unknown-linux-gnu/release/homeberry-hub \
  --output target/hub-packages/homeberry-hub-appliance-arm64.img
```

Flash the resulting `.img` onto an SD card or eMMC with Raspberry Pi Imager, Balena Etcher, or `dd`.

## Security & OTA Updates on Appliance Hardware

- **Hardened systemd sandbox:** Runs unprivileged as `prism-hub` with `UMask=0077`, `NoNewPrivileges=yes`, `PrivateTmp=yes`, `ProtectSystem=strict`, `ProtectHome=yes`, and write access restricted strictly to `/opt/prism-hub`.
- **Zero-knowledge storage:** Every backup, sync packet, and location beacon is encrypted on your Apple devices before leaving them. Physical theft of the Hub hardware never exposes plaintext notes or keys.
- **OTA updates:** Because the binary runs natively (not inside a container), `homeberry-hub update` and the Web Dashboard's one-click updater atomically download, SHA-256 verify, swap, and restart the Hub while preserving `/opt/prism-hub/data`.
