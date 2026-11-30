<div align="center">
  <img src="assets/homeberry-symbol.svg" alt="Homeberry" width="76" height="76" />
  <h1>Homeberry Hub</h1>
  <p><strong>Self-hosted, zero-knowledge household sync, encrypted backups, and live presence — in a single Rust binary.</strong></p>

  <p>
    <a href="https://github.com/homeberry-app/homeberry-hub/actions/workflows/ci.yml"><img src="https://github.com/homeberry-app/homeberry-hub/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
    <a href="LICENSE-MIT"><img src="https://img.shields.io/badge/license-MIT%20%2F%20Apache--2.0-b81b56.svg" alt="License: MIT OR Apache-2.0" /></a>
    <a href="https://github.com/homeberry-app/homeberry-sync"><img src="https://img.shields.io/badge/protocol-homeberry--sync-3a1029.svg" alt="Powered by homeberry-sync" /></a>
    <a href="https://homeberry.app"><img src="https://img.shields.io/badge/built%20for-homeberry.app-e5a654.svg" alt="Homeberry" /></a>
  </p>
</div>

---

**Homeberry Hub** is the optional, self-hosted companion server for [Homeberry](https://homeberry.app). Run it on a Mac mini, Raspberry Pi, NAS, or Linux box you control so your family's iPhone, iPad, and Mac devices stay in sync away from home—without a Homeberry account or third-party cloud.

> **Zero-knowledge by design:** Homeberry Hub only ever stores and relays **end-to-end encrypted blobs** and ephemeral presence ciphertexts. It never holds your decryption keys and cannot read your pages, photos, lists, or locations.

## Features

- **Zero-Knowledge Sync Relay** — Powered by [`homeberry-sync`](https://github.com/homeberry-app/homeberry-sync), holding encrypted latest-state mailboxes with monotonic sequence guards, capability verification, and long-poll wakeups.
- **Live Presence** — Ephemeral 15-second TTL `PresenceHub` so family members see who's viewing or editing a shared page in real time.
- **Encrypted Household Backups** — Bounded, retention-managed encrypted recovery snapshots stored locally in SQLite.
- **QR & mDNS Device Pairing** — Instant local discovery over Bonjour/mDNS plus TLS-pinned QR pairing and admin enrollment approval.
- **Built-in Local Dashboard** — Single-binary embedded web dashboard for pairing devices, monitoring health/events, managing storage quotas, and one-click SHA-256 verified self-updates.
- **Zero External Dependencies** — Bundled SQLite, Rustls TLS, and embedded static UI in one small binary.

## Quick Start

### Option 1: Docker (Multi-Arch `amd64` / `arm64`)

```bash
docker run -d \
  --name homeberry-hub \
  --restart unless-stopped \
  -p 127.0.0.1:8787:8787 \
  -p 8789:8789 \
  -v homeberry-hub-data:/data \
  ghcr.io/homeberry-app/homeberry-hub:latest
```

Open `http://127.0.0.1:8787` to complete first-run setup and pair your devices.

### Option 2: Build & Install from Source (macOS / Linux)

Requires Rust 1.85+ and a C compiler.

```bash
git clone https://github.com/homeberry-app/homeberry-hub.git
cd homeberry-hub
cargo build --release --locked
```

Run directly:

```bash
./target/release/homeberry-hub serve-household ./hub-data 127.0.0.1:8787
```

Or install as a managed `launchd` (macOS) / `systemd` (Linux) service:

```bash
# macOS (user launchd service)
./target/release/homeberry-hub install

# Linux (system systemd service)
./scripts/install-hub-linux.sh
```

## Architecture

Homeberry Hub exposes two listeners:
1. **Local Admin UI (`127.0.0.1:8787` by default)** — Password-protected household dashboard for pairing, storage retention, and updates. Never expose this port directly to the public internet without a private tunnel.
2. **Device TLS Gateway (`0.0.0.0:8789` by default)** — Self-signed, certificate-pinned HTTPS endpoint used by paired Homeberry devices on your LAN or over your own private tunnel (e.g., Tailscale, WireGuard, or reverse proxy).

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
