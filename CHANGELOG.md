# Changelog

## [0.4.2] - 2026-12-23

### Added
- Live AI model catalog discovery (`src/ai_models.rs`) via `POST /admin/ai/models` and `POST /v1/manage/ai/models`, querying Google Gemini (`/v1beta/models` with real `inputTokenLimit`), Anthropic Claude (`/v1/models`), OpenAI (`/v1/models`), and Local Ollama (`/v1/models` + `/api/tags` fallback).
- Automatic self-healing model recovery on `404` / retired-model errors in both `test_connection` and `handle_stream_chat`, upgrading to the provider's live recommended model automatically.
- Live catalog badge and **Refresh models** controls in the embedded Hub Settings AI Add-on card.

## [0.4.1] - 2026-12-23

### Changed
- Upgraded default Google Gemini model to `gemini-3.5-flash-lite` (with `gemini-3.6-flash` and `gemini-3.5-pro` presets) and transparently auto-migrated deprecated `gemini-2.5-*` saved configs.
- Added a live Sidebar update indicator (Settings `Update` badge + clickable `Update available` card on desktop and Settings dot on mobile) that opens directly to Software Updates.
- Bumped Service Worker cache (`homeberry-hub-shell-v2`), added `?v=2` cache-busting to Hub logo/favicon/PWA icon URLs, and stripped query strings in `web_assets::lookup` so upgraded hubs immediately show the new Homeberry mark.

## [0.4.0] - 2026-12-23

### Added
- Strictly opt-in **Hub AI Add-on** (`src/ai_addon.rs`, `enabled: false` by default) supporting **Google Gemini**, **Anthropic Claude**, **OpenAI**, and **Local Ollama / OpenAI-compatible** LAN models with live Server-Sent Events (`text/event-stream`) streaming.
- Authenticated device AI endpoints (`GET /v1/ai/status`, `POST /v1/ai/chat`, `GET/POST /v1/manage/ai`, `POST /v1/manage/ai/test`) and Hub admin endpoints (`POST /admin/ai`, `POST /admin/ai/test`, `POST /admin/ai/reset-usage`) over HTTPS LAN and localhost.
- Real provider token usage tracking, model context-window reporting, and aggregate household counters in `ai-usage.json` (zero prompt or response text storage) plus `0600` symlink-safe config storage in `ai-addon.json`.
- Cloud Hub account deletion, per-tenant quota overrides, and streaming encrypted vault exports with a shared 2 GiB quota.
- Embedded Hub Settings UI **AI Add-on** setup card (`web/app.js`, `web/app.css`) with one-click provider presets, API key save/test, and live token usage stats.

### Changed
- Hardened async concurrency, locking, zero-copy embedded assets, OTA updater safety, and modularized cloud, gateway, relay, updater, and install modules.
- Updated the Homeberry mark across README, macOS app icon, and embedded web assets.

## [0.3.0] - 2026-12-18

### Added
- Multi-tenant zero-knowledge Cloud Hub mode (`serve-cloud`, `Dockerfile.cloud`) with Apple OAuth, StoreKit 2 JWS entitlement verification, tenant dashboard, and encrypted vault export.
- Multiplexed zero-knowledge WebSocket stream (`/v1/stream`) for real-time Hub sync and presence, plus cross-device `RelayEventBus` delivery across distinct device vaults.
- Native bearer-auth Hub management endpoints (`/v1/manage/*`) including `apple_linked` overview status and `homeberry-cloud:v1` enrollment approval codes.
- Hub-wide pause state with instant WebSocket propagation and `503` enforcement while keeping `POST /v1/manage/pairing` open for device-link handoffs.
- Relay body egress circuit breaker, `ETag`/`304` support, and configurable RAM limits.
- Installable AAIF agent skill for Homeberry Hub (`skills/`).

### Changed
- Pointed the default relay API URL to `https://relay.homeberry.app`.
- Raised WebSocket and relay/wait channel capacity to 256 for larger households.
- Hardened relay connector concurrency, wait slots, event bus eviction, Store reuse, WebSocket stream zombie reaping, blocking access checks, Cloud Hub Tokio sizing, ASSN v2 webhooks, and SQLite/quota safety.
- Preserved active access when linking an invite-provisioned Cloud Hub to an Apple Account.
- Updated embedded web UI bundle (`web/app.js`, `web/app.css`) with paused-backup pairing messaging, URL path-segment encoding fixes, and modularized dashboard components.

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
