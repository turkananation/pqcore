#!/usr/bin/env bash
# Cross-compiles the FFI and platform crates for every target whose Rust std
# is available in the active toolchain. A cross build is not an execution:
# only the host and musl rows actually run.
#
#   packaging/checks/check-cross-targets.sh [--require-all]
#
# With --require-all a missing std target is a failure (CI); otherwise it is
# reported as SKIP with the rustup command to install it.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$root"

require_all=0
[[ "${1:-}" == "--require-all" ]] && require_all=1

have_target() {
    local libdir
    libdir="$(rustc --print target-libdir --target "$1" 2>/dev/null)" || return 1
    [[ -d "$libdir" ]]
}

need_target() {
    if have_target "$1"; then
        return 0
    fi
    if [[ "$require_all" -eq 1 ]]; then
        echo "cross-targets: missing Rust std for $1 (run: rustup target add $1)" >&2
        exit 1
    fi
    echo "cross-targets: SKIP $1 (std not installed; rustup target add $1)"
    return 1
}

# cargo check proves the crate (and the ABI layout test) compiles for the
# target without linking it.
check_ffi() {
    need_target "$1" || return 0
    cargo check -q -p pqcore-ffi --tests --target "$1" --locked
    echo "cross-targets: checked pqcore-ffi + ABI tests for $1 (no link)"
}

# no_std platform crates produce rlibs, so cargo build needs no target linker.
build_platform() {
    need_target "$1" || return 0
    cargo build -q -p pqcore-platform-wasm -p pqcore-platform-baremetal -p pqcore-entropy \
        --target "$1" --release --locked
    echo "cross-targets: built platform/entropy rlibs for $1"
}

for target in \
    aarch64-unknown-linux-gnu \
    s390x-unknown-linux-gnu \
    riscv64gc-unknown-linux-gnu \
    aarch64-unknown-linux-musl \
    x86_64-pc-windows-msvc \
    x86_64-pc-windows-gnu \
    aarch64-pc-windows-msvc \
    aarch64-apple-darwin \
    x86_64-apple-darwin \
    aarch64-apple-ios \
    aarch64-apple-ios-sim \
    x86_64-apple-ios \
    aarch64-linux-android \
    armv7-linux-androideabi \
    x86_64-linux-android \
    wasm32-unknown-unknown \
    wasm32-wasip1; do
    check_ffi "$target"
done

for target in \
    wasm32-unknown-unknown \
    wasm32-wasip1 \
    thumbv7em-none-eabihf \
    riscv32imac-unknown-none-elf; do
    build_platform "$target"
done

# The std adapter's Windows CNG path and its non-Unix/non-Windows fallback
# must at least compile for foreign targets, even though they cannot run here.
for target in x86_64-pc-windows-msvc wasm32-unknown-unknown; do
    if need_target "$target"; then
        cargo check -q -p pqcore-platform-std --target "$target" --locked
        echo "cross-targets: checked pqcore-platform-std foreign path for $target (no run)"
    fi
done

echo "cross-targets: passed (compile/link evidence only, no foreign execution)"
