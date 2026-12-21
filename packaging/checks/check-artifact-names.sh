#!/usr/bin/env bash
# Checks that artifact names and ABI/version numbers agree across the header,
# export lists, build script, pkg-config template, and built libraries.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$root"

fail() {
    echo "artifact names: $*" >&2
    exit 1
}

expect() {
    local file="$1" pattern="$2" what="$3"
    grep -qE -- "$pattern" "$file" || fail "$what missing from $file"
}

abi="$(sed -n 's/^#define PQCORE_ABI_VERSION \([0-9][0-9]*\)$/\1/p' include/pqcore.h)"
[[ "$abi" == "1" ]] || fail "expected ABI 1 in include/pqcore.h, found '$abi'"
version="$(sed -n 's/^version = "\([^"]*\)"/\1/p' Cargo.toml | head -n1)"
[[ "$version" == "0.1.0" ]] || fail "expected workspace version 0.1.0, found '$version'"

expect crates/ffi/pqcore-ffi/Cargo.toml '^name = "pqcore-ffi"$' 'package name'
expect crates/ffi/pqcore-ffi/Cargo.toml '^name = "pqcore_ffi"$' 'library name'
expect crates/ffi/pqcore-ffi/build.rs "libpqcore_ffi\\.so\\.$abi" 'Linux SONAME'
expect crates/ffi/pqcore-ffi/build.rs "libpqcore_ffi\\.$abi\\.dylib" 'macOS install name'
expect crates/ffi/pqcore-ffi/pqcore.map "PQCORE_$abi" 'ELF version node'
expect crates/ffi/pqcore-ffi/pqcore.def '^LIBRARY pqcore_ffi$' 'Windows DLL name'
expect packaging/pkgconfig/pqcore.pc.in '-lpqcore_ffi' 'pkg-config library'
expect packaging/pkgconfig/pqcore.pc.in '@VERSION@' 'pkg-config version substitution'
expect packaging/cmake/pqcoreConfig.cmake.in 'pqcore::pqcore_ffi' 'CMake imported target'

cargo build -q -p pqcore-ffi --locked
target_dir="${CARGO_TARGET_DIR:-$root/target}/debug"
for artifact in libpqcore_ffi.a libpqcore_ffi.rlib libpqcore_ffi.so; do
    [[ -f "$target_dir/$artifact" ]] || fail "missing built artifact $artifact"
done
readelf -d "$target_dir/libpqcore_ffi.so" | grep -q "SONAME.*libpqcore_ffi\\.so\\.$abi" \
    || fail "built shared library does not carry SONAME libpqcore_ffi.so.$abi"

echo "artifact names: passed (pqcore_ffi, ABI $abi, version $version, SONAME/install names)"
