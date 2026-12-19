#!/usr/bin/env bash
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root"

first="$(mktemp -d)"
second="$(mktemp -d)"
trap 'rm -rf "$first" "$second"' EXIT

artifact="release/libpqcore_ffi.a"

CARGO_TARGET_DIR="$first" cargo build -p pqcore-ffi --release --locked
CARGO_TARGET_DIR="$second" cargo build -p pqcore-ffi --release --locked

first_hash="$(sha256sum "$first/$artifact" | cut -d' ' -f1)"
second_hash="$(sha256sum "$second/$artifact" | cut -d' ' -f1)"

if [[ "$first_hash" != "$second_hash" ]]; then
    echo "reproducible check: $artifact differs between two clean builds" >&2
    echo "  first:  $first_hash" >&2
    echo "  second: $second_hash" >&2
    exit 1
fi

echo "reproducible check: passed ($artifact sha256 $first_hash)"
