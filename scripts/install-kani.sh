#!/usr/bin/env bash
set -euo pipefail

version="0.68.0"
target="x86_64-unknown-linux-gnu"
bundle_sha256="32e2b484d73ede0bbf64a2cf0879c4259422497d8aec4ee67d448de9ae7843d3"
rust_toolchain="nightly-2026-08-21"
kani_home="${KANI_HOME:-$HOME/.kani}"
kani_dir="$kani_home/kani-$version"

if [[ "$(uname -s)" != "Linux" || "$(uname -m)" != "x86_64" ]]; then
    echo "install-kani: Linux x86_64 is required by this pinned installation recipe" >&2
    exit 1
fi

if [[ ! -x "$kani_dir/bin/kani-driver" ]]; then
    mkdir -p "$kani_dir"
    tmpdir="$(mktemp -d)"
    trap 'rm -rf "$tmpdir"' EXIT

    bundle="$tmpdir/kani-$version-$target.tar.gz"
    url="https://github.com/model-checking/kani/releases/download/kani-$version/kani-$version-$target.tar.gz"
    curl -fsSL --retry 3 -o "$bundle" "$url"
    printf '%s  %s\n' "$bundle_sha256" "$bundle" | sha256sum -c -
    tar --strip-components=1 -xzf "$bundle" -C "$kani_dir"

    rm -rf "$tmpdir"
    trap - EXIT
fi

rustup toolchain install "$rust_toolchain" --profile minimal \
    --component llvm-tools,rustc-dev,rust-src,rustfmt

sysroot="$(rustup run "$rust_toolchain" rustc --print sysroot)"
ln -sfn "$sysroot" "$kani_dir/toolchain"
ln -sf kani-driver "$kani_dir/bin/cargo-kani"
ln -sf kani-driver "$kani_dir/bin/kani"

echo "Kani $version installed in $kani_dir"
echo "Add it to PATH with: export PATH=\"$kani_dir/bin:\$PATH\""
