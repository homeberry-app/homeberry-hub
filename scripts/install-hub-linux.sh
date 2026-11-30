#!/bin/sh
# Run as an ordinary user from a homeberry-hub checkout. Cargo never runs as root.
set -eu
if [ "$(uname -s)" != Linux ]; then
    echo 'This installer is for Linux. On macOS run: cargo build --release --locked && ./target/release/homeberry-hub install' >&2
    exit 1
fi
if [ "$(id -u)" = 0 ]; then
    echo 'Run as your regular user; the installer uses sudo only for packages and the machine service.' >&2
    exit 1
fi
cd "$(dirname "$0")/.."
if ! command -v cargo >/dev/null 2>&1 || ! command -v cc >/dev/null 2>&1; then
    if command -v pacman >/dev/null 2>&1; then
        sudo pacman -S --needed --noconfirm rust base-devel
    else
        echo 'Install Rust/Cargo and a C compiler using your Linux package manager, then rerun this command.' >&2
        exit 1
    fi
fi
cargo build --release --locked
sudo target/release/homeberry-hub install --system "$@"
