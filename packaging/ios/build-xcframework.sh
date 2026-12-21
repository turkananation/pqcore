#!/usr/bin/env bash
# Builds the iOS static libraries and combines them into PQCore.xcframework.
#
# Requires a macOS host with Xcode (lipo, xcodebuild). Device tests need
# signing and an Apple Developer Program membership; simulator tests run on a
# macOS runner. Nothing here can run on Linux.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$root"

if [[ "$(uname -s)" != "Darwin" ]]; then
    echo "ios build: requires a Darwin host with Xcode" >&2
    exit 1
fi

export ZERO_AR_DATE=1
out="${OUT:-$root/dist/ios}"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
mkdir -p "$out"

for target in aarch64-apple-ios aarch64-apple-ios-sim x86_64-apple-ios; do
    rustup target add "$target" >/dev/null 2>&1 || true
    cargo build -p pqcore-ffi --release --locked --target "$target"
done

mkdir -p "$work/device" "$work/sim" "$work/include"
cp target/aarch64-apple-ios/release/libpqcore_ffi.a "$work/device/"
lipo -create -output "$work/sim/libpqcore_ffi.a" \
    target/aarch64-apple-ios-sim/release/libpqcore_ffi.a \
    target/x86_64-apple-ios/release/libpqcore_ffi.a

cp include/pqcore.h "$work/include/"
cp packaging/ios/PQCore.modulemap "$work/include/module.modulemap"

rm -rf "$out/PQCore.xcframework"
xcodebuild -create-xcframework \
    -library "$work/device/libpqcore_ffi.a" -headers "$work/include" \
    -library "$work/sim/libpqcore_ffi.a" -headers "$work/include" \
    -output "$out/PQCore.xcframework"

echo "ios build: PQCore.xcframework staged under $out"
echo "ios build: simulator tests run on a macOS runner; device tests need signing"
