#!/bin/sh
# Package a host/target-specific Homeberry Hub binary tarball.
set -eu
cd "$(dirname "$0")/.."
target=${1:-$(rustc -vV | sed -n 's/^host: //p')}
cargo build --release --locked --target "$target"
stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT HUP INT TERM
cp "target/$target/release/homeberry-hub" "$stage/homeberry-hub"
cp README.md brand.json "$stage/"
mkdir -p target/hub-packages
tar -czf "target/hub-packages/homeberry-hub-$target.tar.gz" -C "$stage" homeberry-hub README.md brand.json
shasum -a 256 "target/hub-packages/homeberry-hub-$target.tar.gz"
