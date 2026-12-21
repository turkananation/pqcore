#!/usr/bin/env bash
# Builds the Android AAR payload: one shared library per ABI, the JNI shim,
# the Kotlin facade source, manifest, and consumer rules.
#
# Requires an Android NDK (r28 or newer for 16 KB pages on the 64-bit ABIs;
# armeabi-v7a is 32-bit and stays 4 KB aligned) and, for classes.jar, kotlinc.
# Execution is device/emulator only and is not attempted here.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$root"

fail() {
    echo "android build: $*" >&2
    exit 1
}

ndk="${ANDROID_NDK_HOME:-${NDK_HOME:-}}"
[[ -n "$ndk" && -d "$ndk" ]] || fail "set ANDROID_NDK_HOME to an NDK r28+ installation"

api="${ANDROID_API:-28}"
case "$(uname -s)" in
    Darwin) host_tag="darwin-x86_64" ;;
    Linux) host_tag="linux-x86_64" ;;
    *) fail "unsupported host $(uname -s)" ;;
esac
toolchain="$ndk/toolchains/llvm/prebuilt/$host_tag"
[[ -d "$toolchain" ]] || fail "missing NDK toolchain $toolchain"

out="${OUT:-$root/dist/android}"
version="$(cargo pkgid -p pqcore-ffi | sed 's/.*[#@]//')"
stage="$out/aar"
rm -rf "$stage"
mkdir -p "$stage/jni" "$stage/assets/kotlin/com/pqcore"

triples=(aarch64-linux-android armv7-linux-androideabi x86_64-linux-android)
abis=(arm64-v8a armeabi-v7a x86_64)
clang_prefixes=(aarch64-linux-android armv7a-linux-androideabi x86_64-linux-android)
# 16 KB page alignment applies to the 64-bit ABIs; armeabi-v7a is 32-bit and
# uses 4 KB pages.
alignments=(0x4000 0x1000 0x4000)
alignment_labels=("16 KB" "4 KB" "16 KB")

for index in "${!triples[@]}"; do
    target="${triples[$index]}"
    abi="${abis[$index]}"
    clang_prefix="${clang_prefixes[$index]}"
    alignment="${alignments[$index]}"
    alignment_label="${alignment_labels[$index]}"
    linker="$toolchain/bin/${clang_prefix}${api}-clang"
    [[ -x "$linker" ]] || fail "missing NDK linker $linker"

    upper="$(printf '%s' "$target" | tr 'a-z-' 'A-Z_')"
    export "CARGO_TARGET_${upper}_LINKER=$linker"

    rustc --print target-libdir --target "$target" >/dev/null 2>&1 \
        || fail "Rust std for $target is not installed (rustup target add $target)"

    cargo build -q -p pqcore-ffi --release --locked --target "$target"

    mkdir -p "$stage/jni/$abi"
    install -m 0755 "target/$target/release/libpqcore_ffi.so" "$stage/jni/$abi/libpqcore_ffi.so"
    if [[ -x "$toolchain/bin/llvm-strip" ]]; then
        "$toolchain/bin/llvm-strip" --strip-debug "$stage/jni/$abi/libpqcore_ffi.so"
    fi

    "$linker" -shared -fPIC \
        -I"$toolchain/sysroot/usr/include" -Iinclude \
        packaging/android/jni/pqcore_jni.c \
        -L"$stage/jni/$abi" -lpqcore_ffi \
        -o "$stage/jni/$abi/libpqcore_jni.so"

    if [[ -x "$toolchain/bin/llvm-readelf" ]]; then
        loads="$("$toolchain/bin/llvm-readelf" -lW "$stage/jni/$abi/libpqcore_ffi.so")"
        grep -qE "LOAD.*${alignment}" <<<"$loads" \
            || fail "$abi is not ${alignment_label} page aligned (expected LOAD alignment ${alignment}; use NDK r28+ for 64-bit ABIs)"
    fi
done

cp packaging/android/AndroidManifest.xml "$stage/AndroidManifest.xml"
cp packaging/android/consumer-rules.pro "$stage/consumer-rules.pro"
cp packaging/android/kotlin/com/pqcore/Pqcore.kt "$stage/assets/kotlin/com/pqcore/Pqcore.kt"

if command -v kotlinc >/dev/null 2>&1 && command -v jar >/dev/null 2>&1; then
    classes="$out/classes"
    rm -rf "$classes"
    mkdir -p "$classes"
    kotlinc packaging/android/kotlin -d "$classes/classes.jar"
    cp "$classes/classes.jar" "$stage/classes.jar"
else
    echo "android build: kotlinc/jar absent; AAR ships the Kotlin facade source only" >&2
fi

command -v zip >/dev/null 2>&1 || fail "zip is required to assemble the AAR"
(cd "$stage" && zip -qr "$out/pqcore-$version-android.aar" .)

echo "android build: staged $out/pqcore-$version-android.aar ($(du -h "$out/pqcore-$version-android.aar" | cut -f1))"
echo "android build: execution needs an emulator or device (x86_64 emulator / arm64 device)"
