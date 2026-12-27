#!/bin/sh
# Run from any directory with cargo-zigbuild, Zig and the Rust targets installed.
set -eu
cd "$(dirname "$0")/.."
version=$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -1)
out="dist/v$version/lite"
mkdir -p "$out"
: > "$out/checksums.tmp"
for arch in armv7 aarch64 x86_64; do
    case "$arch" in
        armv7) target=armv7-unknown-linux-musleabihf; label=armv7hf ;;
        aarch64) target=aarch64-unknown-linux-musl; label=arm64 ;;
        x86_64) target=x86_64-unknown-linux-musl; label=amd64 ;;
    esac
    cargo zigbuild --release --target "$target" --no-default-features --features lite --bin subtty-lite
    name="subtty-lite-v$version-linux-$label-musl"
    install -m 755 "${CARGO_TARGET_DIR:-target}/$target/release/subtty-lite" "$out/$name"
    file "$out/$name" | grep -E 'statically linked|static-pie linked'
    (cd "$out" && shasum -a 256 "$name" >> checksums.tmp)
done
mv "$out/checksums.tmp" "$out/SHA256SUMS.txt"
