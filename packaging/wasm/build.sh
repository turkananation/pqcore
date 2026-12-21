#!/usr/bin/env bash
# Builds and runs the wasm smoke tests for wasm32-unknown-unknown and
# wasm32-wasip1 under Node. Build and execution are real; nothing here is a
# browser or device test.
#
#   packaging/wasm/build.sh
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$root"

smoke_dir="packaging/wasm/wasm-smoke"

have_target() {
    local libdir
    libdir="$(rustc --print target-libdir --target "$1" 2>/dev/null)" || return 1
    [[ -d "$libdir" ]]
}

command -v node >/dev/null 2>&1 || {
    echo "wasm build: node is required" >&2
    exit 1
}

# The FFI cdylib itself for both wasm environments.
for target in wasm32-unknown-unknown wasm32-wasip1; do
    have_target "$target" || {
        echo "wasm build: missing Rust std for $target (rustup target add $target)" >&2
        exit 1
    }
    cargo build -q -p pqcore-ffi --target "$target" --release --locked
done

# The smoke cdylib that drives the C ABI from inside wasm.
(
    cd "$smoke_dir"
    cargo build -q --release --target wasm32-unknown-unknown
    cargo build -q --release --target wasm32-wasip1
)

node packaging/wasm/test-wasm.mjs \
    "$smoke_dir/target/wasm32-unknown-unknown/release/pqcore_wasm_smoke.wasm" \
    target/wasm32-unknown-unknown/release/pqcore_ffi.wasm

node packaging/wasm/test-wasm.mjs \
    "$smoke_dir/target/wasm32-wasip1/release/pqcore_wasm_smoke.wasm"

echo "wasm build: passed (wasm32-unknown-unknown and wasm32-wasip1 built and executed under Node)"
