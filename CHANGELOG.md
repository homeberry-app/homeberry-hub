# Changelog

## [0.2.1] - 2026-12-03

### Added
- Embedded outbound `PRLY0001` TLS 1.3 relay connector (`src/relay_connector.rs`) directly inside `homeberry-hub` — no separate connector binary, VPN, or router port-forwarding required.
- One-click **Enable Away-from-Home Access** flow in the Hub Dashboard (with zero-knowledge hash-only enrollment against the open-source [`homeberry-relay`](https://github.com/homeberry-app/homeberry-relay), plus a **Self-host your own relay** form for power users and collapsible **Advanced: Custom HTTPS / Tailscale Funnel** controls).
- Optional macOS Developer ID signing + Apple Notarization/stapling and OTA mirror automation in `.github/workflows/release.yml`.

## [0.2.0] - 2026-12-03

### Added
- Native executable-first installers (`scripts/install.sh` for macOS/Linux/Raspberry Pi and `scripts/install.ps1` for Windows) with SHA-256 verification.
- Native macOS Menu Bar app (`Homeberry Hub.app` + `.dmg`) bundling the headless Hub binary with live status, LAN URL copy, and one-click dashboard launch.
- Native `.deb` packager (`scripts/package-deb.sh`) for Debian, Ubuntu, and Raspberry Pi OS.
- Turnkey IoT appliance kit (`packaging/appliance/`) with zero-touch `cloud-init` and reproducible ARM64 flashable image builder (`build-pi-image.sh`).
- Embedded LAN-ready PWA dashboard (`/manifest.webmanifest`, shell-only `/sw.js`, strict-CSP `/admin/pwa.js`, and 180/192/512 PNG icons) plus `_https._tcp.local.` mDNS advertisement.
- Cross-platform Windows Scheduled Task install/uninstall/status, hardened Linux `systemd` sandboxing, and `start`, `open`, `info`, and `install --open` CLI commands.

## [0.1.5] - 2026-11-30

### Changed
- Extracted `homeberry-hub` into its own standalone open-source repository (`MIT OR Apache-2.0`).
- Powered live presence (`PresenceHub`) and constant-time relay capability verification directly via [`homeberry-sync`](https://github.com/homeberry-app/homeberry-sync) `v0.1.1`.
