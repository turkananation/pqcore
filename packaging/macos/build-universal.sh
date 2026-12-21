#!/usr/bin/env bash
# Builds a universal (arm64 + x86_64) macOS static archive and dylib.
#
# Requires a macOS host with Xcode command-line tools (lipo, otool, codesign).
# Nothing here runs on Linux, and no notarization is attempted: that needs an
# Apple Developer Program membership and external credentials.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$root"

if [[ "$(uname -s)" != "Darwin" ]]; then
    echo "macos build: requires a Darwin host (lipo/otool/codesign)" >&2
    exit 1
fi

export ZERO_AR_DATE=1
export CARGO_INCREMENTAL=0

out="${OUT:-$root/dist/macos}"
mkdir -p "$out"

targets=(aarch64-apple-darwin x86_64-apple-darwin)
for target in "${targets[@]}"; do
    rustup target add "$target" >/dev/null 2>&1 || true
    cargo build -p pqcore-ffi --release --locked --target "$target"
done

lipo -create -output "$out/libpqcore_ffi.a" \
    target/aarch64-apple-darwin/release/libpqcore_ffi.a \
    target/x86_64-apple-darwin/release/libpqcore_ffi.a
lipo -archs "$out/libpqcore_ffi.a"

lipo -create -output "$out/libpqcore_ffi.1.dylib" \
    target/aarch64-apple-darwin/release/libpqcore_ffi.dylib \
    target/x86_64-apple-darwin/release/libpqcore_ffi.dylib

# lipo invalidates any signature, so sign after combining (ad-hoc here).
codesign --force --sign - "$out/libpqcore_ffi.1.dylib"
codesign --verify --strict "$out/libpqcore_ffi.1.dylib"

otool -D "$out/libpqcore_ffi.1.dylib" | grep -q '@rpath/libpqcore_ffi.1.dylib' || {
    echo "macos build: install name is not @rpath/libpqcore_ffi.1.dylib" >&2
    exit 1
}
otool -L "$out/libpqcore_ffi.1.dylib" >/dev/null

exported="$(nm -gU "$out/libpqcore_ffi.1.dylib" | awk '{print $3}' | grep '^_pqcore_' | sort -u)"
expected="$(sed -n 's/^\(_pqcore_[a-z0-9_]*\)$/\1/p' crates/ffi/pqcore-ffi/pqcore.symbols | sort -u)"
[[ "$exported" == "$expected" ]] || {
    echo "macos build: dylib exports differ from pqcore.symbols" >&2
    diff -u <(printf '%s\n' "$expected") <(printf '%s\n' "$exported") >&2 || true
    exit 1
}
[[ "$(printf '%s\n' "$exported" | wc -l)" -eq 13 ]] || {
    echo "macos build: expected 13 pqcore exports" >&2
    exit 1
}

mkdir -p "$out/include" "$out/lib/pkgconfig" "$out/lib/cmake/pqcore"
install -m 0644 include/pqcore.h "$out/include/pqcore.h"
version="$(cargo pkgid -p pqcore-ffi | sed 's/.*[#@]//')"
sed -e "s|@PREFIX@|$out|g" -e "s|@VERSION@|$version|g" \
    -e "s|@LIBS_PRIVATE@|-lpthread -ldl -lm|g" \
    packaging/pkgconfig/pqcore.pc.in >"$out/lib/pkgconfig/pqcore.pc"

echo "macos build: universal archive and dylib staged under $out"
echo "macos build: notarization is unverified (needs Apple credentials)"
