# Contributing to Homeberry Hub

Thanks for your interest in contributing to Homeberry Hub!

## Local Checks

Before opening a pull request, please ensure all checks pass:

```bash
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test --locked
```

## Guidelines

- Preserve wire compatibility with deployed Homeberry iPhone, iPad, and Mac clients.
- Never store plaintext household content or device decryption keys on the Hub.
- Keep `Cargo.lock` up to date and verify builds with `--locked`.
- All contributions are dual-licensed under `MIT OR Apache-2.0`.
