# Security Policy

## Threat Model

Homeberry Hub is designed as an **untrusted, zero-knowledge relay and encrypted backup host**:

- All page snapshots, CRDT updates, live presence payloads, and recovery backups are encrypted end-to-end on client devices before leaving the device.
- Channel authorization uses constant-time capability verification (`homeberry_sync_core::verify_capability`).
- Device traffic uses TLS with certificate pinning established during QR pairing.
- The admin dashboard binds to `127.0.0.1` by default, enforces rate-limited password authentication, and verifies self-update tarballs against SHA-256 manifests.

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities.

Instead, report vulnerabilities privately via GitHub Security Advisories on this repository or email **security@homeberry.app**. We will acknowledge receipt within 48 hours.
