---
name: homeberry-hub
description: Build, configure, package, or troubleshoot Homeberry Hub — the single-binary Rust 2024 self-hosted, zero-knowledge household sync relay, encrypted backup store, mDNS server, and LAN PWA dashboard for Homeberry (homeberry-app/homeberry-hub).
---

# Homeberry Hub (`homeberry-app/homeberry-hub`)

Single-binary Rust 2024 companion server (`MIT OR Apache-2.0`) for [Homeberry](https://homeberry.app) — bundling SQLite (`rusqlite`/Diesel), Rustls TLS 1.3, mDNS/Bonjour discovery, embedded LAN PWA dashboard (`127.0.0.1:8787` / LAN HTTPS `:8789`), and the `homeberry-sync` zero-knowledge relay.

## Key Architectural Guarantees

- **Zero-knowledge by design:** Homeberry Hub only stores and relays end-to-end encrypted blobs (`HBSYNC01`), monotonic mailboxes, encrypted backup snapshots, and ephemeral 15-second TTL presence ciphertexts. It NEVER holds decryption keys or reads plaintext household data.
- **No Docker / zero external runtime deps:** Single native binary with bundled SQLite, Rustls, and embedded dashboard assets; distributed via macOS `.dmg` menu-bar app, Linux `.deb`, one-line checksum-verified installers, Windows PowerShell installer, and ARM64 Raspberry Pi appliance scripts under `packaging/`.
- **Upstream sync dependency:** Pulls `homeberry-sync-core` and `homeberry-sync-relay` from `homeberry-app/homeberry-sync` pinned by release tag in `Cargo.toml`.

## Verified Commands

```bash
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test --locked
cargo build --release --locked
```

## Working Rules

1. **Preserve zero-knowledge invariants:** Never log capability secrets, never add plaintext inspection endpoints, and never weaken TLS or SHA-256 verification on OTA updates/installers.
2. **Rust Edition 2024 discipline:** Keep `Cargo.lock` intact (`--locked`), avoid `unwrap()` in request/relay paths, and pass `cargo clippy --all-targets -- -D warnings`.
3. **Local-first UX:** Keep LAN pairing QR, mDNS advertisement, and embedded PWA functional completely offline with zero external CDN or telemetry requests.
