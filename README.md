<div align="center">
  <img src="assets/homeberry-symbol.svg" alt="Homeberry" width="76" height="76" />
  <h1>Homeberry Hub</h1>
  <p><strong>Self-hosted, zero-knowledge household sync, encrypted backups, live presence, and LAN PWA dashboard — in a single native executable.</strong></p>

  <p>
    <a href="https://github.com/homeberry-app/homeberry-hub/actions/workflows/ci.yml"><img src="https://github.com/homeberry-app/homeberry-hub/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
    <a href="LICENSE-MIT"><img src="https://img.shields.io/badge/license-MIT%20%2F%20Apache--2.0-b81b56.svg" alt="License: MIT OR Apache-2.0" /></a>
    <a href="https://github.com/homeberry-app/homeberry-sync"><img src="https://img.shields.io/badge/protocol-homeberry--sync-3a1029.svg" alt="Powered by homeberry-sync" /></a>
    <a href="https://homeberry.app"><img src="https://img.shields.io/badge/built%20for-homeberry.app-e5a654.svg" alt="Homeberry" /></a>
  </p>
</div>

---

**Homeberry Hub** is the optional, self-hosted companion server for [Homeberry](https://homeberry.app). Run it on a Mac, Windows PC, Linux box, Raspberry Pi, or dedicated IoT appliance so your family's iPhone, iPad, and Mac devices stay in sync away from home—without Docker, a Homeberry account, or third-party cloud.

> **Zero-knowledge by design:** Homeberry Hub only ever stores and relays **end-to-end encrypted blobs** and ephemeral presence ciphertexts. It never holds your decryption keys and cannot read your pages, photos, lists, or locations.

## Features

- **Single Native Executable (No Docker Required)** — Zero external runtime dependencies: bundled SQLite, Rustls TLS 1.3, mDNS/Bonjour, and embedded PWA dashboard in one ~10–15 MB binary.
- **Zero-Knowledge Sync Relay** — Powered by [`homeberry-sync`](https://github.com/homeberry-app/homeberry-sync), holding encrypted latest-state mailboxes with monotonic sequence guards, capability verification, and long-poll wakeups.
- **Installable LAN Web Dashboard PWA** — Embedded dashboard accessible locally (`http://127.0.0.1:8787/`) and over LAN HTTPS (`https://<hub-ip>:8789/`) with Web App Manifest, Service Worker app shell, pairing QR, device management, and SHA-256 verified one-click OTA updates.
- **Native Desktop & IoT Ready** — Double-click **Homeberry Hub.app** menu bar app on macOS (`.dmg`), one-line native installers for macOS / Linux / Raspberry Pi / Windows, `.deb` packages, and a turnkey ARM64 IoT appliance kit.
- **Live Presence & Encrypted Backups** — Ephemeral 15-second TTL presence and bounded, retention-managed encrypted recovery snapshots stored locally in SQLite.

---

## Quick Start (Native Executable — Recommended)

### macOS (Click-to-Install Menu Bar App)

1. Download **`Homeberry-Hub-macos-arm64.dmg`** from [GitHub Releases](https://github.com/homeberry-app/homeberry-hub/releases/latest) and drag **Homeberry Hub.app** to Applications.
2. Open **Homeberry Hub** — it starts automatically as a background service, lives quietly in your menu bar, and opens the dashboard.
3. Or install via one-line CLI:
   ```sh
   curl -fsSL https://github.com/homeberry-app/homeberry-hub/releases/latest/download/install.sh | sh
   ```

### Linux & Raspberry Pi (One-Line Install or `.deb`)

**One-line checksum-verified install** (auto-detects `x86_64` / `aarch64`, installs hardened `systemd` service):
```sh
curl -fsSL https://github.com/homeberry-app/homeberry-hub/releases/latest/download/install.sh | sudo sh
```

**Or Debian / Ubuntu / Raspberry Pi OS `.deb` package:**
```sh
sudo apt install ./homeberry-hub_*_arm64.deb   # or amd64.deb
```

### Windows (PowerShell One-Liner)

```powershell
irm https://github.com/homeberry-app/homeberry-hub/releases/latest/download/install.ps1 | iex
```

### Dedicated IoT / Raspberry Pi Appliance

See [`packaging/appliance/README.md`](packaging/appliance/README.md) for zero-touch `cloud-init` provisioning and the reproducible ARM64 flashable image builder (`build-pi-image.sh`).

---

## Managing Your Hub

Once installed, open **Homeberry → Settings → Homeberry Hub** on your iPhone, iPad, or Mac on the same Wi-Fi — your Hub appears automatically via Bonjour/mDNS.

Useful CLI commands:
```sh
homeberry-hub info      # Show version, local PWA URL, LAN HTTPS URL, mDNS host & TLS fingerprint
homeberry-hub open      # Open the local dashboard PWA in your default browser
homeberry-hub status    # Check background service status (launchd / systemd / Windows Task)
homeberry-hub update    # Check and apply SHA-256 verified OTA updates
homeberry-hub uninstall # Stop & remove background service (always preserves encrypted data)
```

---

## Alternative: Docker or Build from Source

<details>
<summary><strong>Docker (Multi-Arch amd64 / arm64)</strong></summary>

```bash
docker run -d \
  --name homeberry-hub \
  --restart unless-stopped \
  -p 127.0.0.1:8787:8787 \
  -p 8789:8789 \
  -v homeberry-hub-data:/data \
  ghcr.io/homeberry-app/homeberry-hub:latest
```

</details>

<details>
<summary><strong>Build from Source (macOS / Linux / Windows)</strong></summary>

Requires Rust 1.85+ and a C compiler.

```bash
git clone https://github.com/homeberry-app/homeberry-hub.git
cd homeberry-hub
cargo build --release --locked

# Install as a managed background service:
./target/release/homeberry-hub install --open

# Build the macOS Menu Bar .app & .dmg:
./scripts/package-macos-app.sh

# Build a Debian / Raspberry Pi .deb:
./scripts/package-deb.sh
```

</details>

## Architecture

Homeberry Hub exposes two listeners from one headless binary:
1. **Local Admin Dashboard PWA (`127.0.0.1:8787`)** — Loopback-only dashboard (browser secure context for instant PWA install) for first-run setup, pairing, storage retention, and OTA updates.
2. **Device TLS Gateway & LAN PWA (`0.0.0.0:8789`)** — Self-signed, certificate-pinned TLS 1.3 endpoint used by paired Homeberry devices on your LAN (advertised via `_prism-hub._tcp.local.` and `_https._tcp.local.`), plus opt-in password-protected LAN access to the same embedded PWA dashboard.

All sync presence and capability verification primitives are shared with our open-source protocol workspace: **[`homeberry-app/homeberry-sync`](https://github.com/homeberry-app/homeberry-sync)**.

## Development & Verification

```bash
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test --locked
```

## Security

See [SECURITY.md](SECURITY.md) for our threat model and vulnerability disclosure process.

## License

Dual-licensed under either of:

- **MIT License** ([LICENSE-MIT](LICENSE-MIT))
- **Apache License, Version 2.0** ([LICENSE-APACHE](LICENSE-APACHE))

at your option.
