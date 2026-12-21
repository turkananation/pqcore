#!/usr/bin/env bash
# Two clean release builds with the documented reproducible-build flags; the
# static and shared artifacts must hash identically.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root"

# shellcheck disable=SC1091
. packaging/reproducible.env

first="$(mktemp -d)"
second="$(mktemp -d)"
trap 'rm -rf "$first" "$second"' EXIT

CARGO_TARGET_DIR="$first" cargo build -p pqcore-ffi --release --locked
CARGO_TARGET_DIR="$second" cargo build -p pqcore-ffi --release --locked

for artifact in release/libpqcore_ffi.a release/libpqcore_ffi.so; do
    [[ -f "$first/$artifact" ]] || {
        echo "reproducible packaging check: missing $artifact" >&2
        exit 1
    }
    first_hash="$(sha256sum "$first/$artifact" | cut -d' ' -f1)"
    second_hash="$(sha256sum "$second/$artifact" | cut -d' ' -f1)"
    if [[ "$first_hash" != "$second_hash" ]]; then
        echo "reproducible packaging check: $artifact differs between two clean builds" >&2
        echo "  first:  $first_hash" >&2
        echo "  second: $second_hash" >&2
        exit 1
    fi
    echo "reproducible packaging check: $artifact sha256 $first_hash"
done

echo "reproducible packaging check: passed (static and shared artifacts)"
