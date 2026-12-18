#!/usr/bin/env bash
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root"

cargo build -p pqcore-ffi --locked

target_dir="${CARGO_TARGET_DIR:-$root/target}/debug"
static_lib="$target_dir/libpqcore_ffi.a"

if [[ ! -f "$static_lib" ]]; then
    echo "ffi smoke check: expected FFI library is missing: $static_lib" >&2
    exit 1
fi

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

cc -std=c11 -Wall -Wextra -Werror -Iinclude \
    tests/ffi_header_smoke.c "$static_lib" -lpthread -ldl -lm \
    -o "$tmp/ffi_smoke"
"$tmp/ffi_smoke"

echo "ffi smoke check: passed (C link/run over the static library)"
