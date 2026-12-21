#!/usr/bin/env bash
# Installs into a scratch prefix and proves the installed layout works for
# shared and static C consumers through pkg-config.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$root"

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

export PREFIX="$tmp/prefix"
packaging/linux/install.sh

real="$(find "$PREFIX/lib" -maxdepth 1 -name 'libpqcore_ffi.so.*.*' -print -quit)"
[[ -n "$real" ]] || {
    echo "verify-install: versioned shared library missing" >&2
    exit 1
}
[[ -L "$PREFIX/lib/libpqcore_ffi.so.1" ]] || {
    echo "verify-install: SONAME symlink missing" >&2
    exit 1
}
[[ -L "$PREFIX/lib/libpqcore_ffi.so" ]] || {
    echo "verify-install: linker-name symlink missing" >&2
    exit 1
}
readelf -d "$real" | grep -q 'SONAME.*libpqcore_ffi.so.1' || {
    echo "verify-install: installed library has the wrong SONAME" >&2
    exit 1
}

export PKG_CONFIG_PATH="$PREFIX/lib/pkgconfig"
pkg-config --exists pqcore
pkg-config --modversion pqcore | grep -qx '0.1.0'

read -r -a cflags <<<"$(pkg-config --cflags pqcore)"
read -r -a libs <<<"$(pkg-config --libs pqcore)"
read -r -a static_libs <<<"$(pkg-config --libs --static pqcore)"
static_without=()
for flag in "${static_libs[@]}"; do
    if [[ "$flag" != "-lpqcore_ffi" ]]; then
        static_without+=("$flag")
    fi
done

cc -std=c11 -Wall -Wextra -Werror tests/ffi_header_smoke.c \
    "${cflags[@]}" "${libs[@]}" \
    -o "$tmp/shared_smoke"
LD_LIBRARY_PATH="$PREFIX/lib" "$tmp/shared_smoke"

cc -std=c11 -Wall -Wextra -Werror tests/ffi_header_smoke.c \
    "${cflags[@]}" "$PREFIX/lib/libpqcore_ffi.a" \
    "${static_without[@]}" \
    -o "$tmp/static_smoke"
"$tmp/static_smoke"

# CMake consumers get the same imported target.
mkdir -p "$tmp/cmake"
cat >"$tmp/cmake/CMakeLists.txt" <<'EOF'
cmake_minimum_required(VERSION 3.20)
project(pqcore_consumer C)
find_package(pqcore 0.1 CONFIG REQUIRED)
add_executable(consumer consumer.c)
target_link_libraries(consumer PRIVATE pqcore::pqcore_ffi)
EOF
cat >"$tmp/cmake/consumer.c" <<'EOF'
#include "pqcore.h"
int main(void) { return pqcore_abi_version() == PQCORE_ABI_VERSION ? 0 : 1; }
EOF
cmake -S "$tmp/cmake" -B "$tmp/cmake/build" \
    -DCMAKE_PREFIX_PATH="$PREFIX/lib/cmake/pqcore" >/dev/null
cmake --build "$tmp/cmake/build" >/dev/null
LD_LIBRARY_PATH="$PREFIX/lib" "$tmp/cmake/build/consumer"

echo "verify-install: passed (shared smoke, static smoke, pkg-config, CMake target)"
