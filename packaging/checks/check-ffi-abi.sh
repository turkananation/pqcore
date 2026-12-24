#!/usr/bin/env bash
# Checks the C ABI artifact against include/pqcore.h and the canonical export
# lists. Runs on Linux x86_64 with the pinned Rust toolchain.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$root"

fail() {
    echo "ffi abi check: $*" >&2
    exit 1
}

header="include/pqcore.h"
map="crates/ffi/pqcore-ffi/pqcore.map"
def="crates/ffi/pqcore-ffi/pqcore.def"
symbols="crates/ffi/pqcore-ffi/pqcore.symbols"

for file in "$header" "$map" "$def" "$symbols"; do
    [[ -f "$file" ]] || fail "missing $file"
done

cargo build -p pqcore-ffi --locked

target_dir="${CARGO_TARGET_DIR:-$root/target}/debug"
shared="$target_dir/libpqcore_ffi.so"
[[ -f "$shared" ]] || fail "missing shared library $shared"

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

grep -oE 'pqcore_[a-z0-9_]+\(' "$header" | tr -d '(' | sort -u >"$tmp/header"
nm -D --defined-only "$shared" \
    | awk '{print $3}' \
    | sed 's/@@.*//' \
    | grep -E '^pqcore_' \
    | sort -u >"$tmp/exports"

diff -u "$tmp/header" "$tmp/exports" || fail "header and shared-library exports differ"

count="$(wc -l <"$tmp/header")"
[[ "$count" -eq 82 ]] || fail "expected 82 exported functions, found $count"

# Nothing else may be exported from the shared library.
total="$(nm -D --defined-only "$shared" | wc -l)"
[[ "$total" -eq "$count" ]] \
    || fail "shared library exports $total symbols, expected exactly $count"

# The static archive exposes the same 82 global text symbols.
static="$target_dir/libpqcore_ffi.a"
[[ -f "$static" ]] || fail "missing static archive $static"
nm -g --defined-only "$static" 2>/dev/null \
    | awk '$2 == "T" && $3 ~ /^pqcore_/ {print $3}' \
    | sort -u >"$tmp/static_exports"
diff -u "$tmp/header" "$tmp/static_exports" \
    || fail "static archive exports differ from the header"

# The canonical ABI-1 version-script list must agree with the header.
sed -n 's/^[[:space:]]*\(pqcore_[a-z0-9_]*\);$/\1/p' "$map" | sort -u >"$tmp/map"
diff -u "$tmp/header" "$tmp/map" || fail "pqcore.map differs from the header"

# Canonical per-format export lists must agree with the header.
sed -n 's/^[[:space:]]*\(pqcore_[a-z0-9_]*\)$/\1/p' "$def" | sort -u >"$tmp/def"
diff -u "$tmp/header" "$tmp/def" || fail "pqcore.def differs from the header"

sed -n 's/^_\(pqcore_[a-z0-9_]*\)$/\1/p' "$symbols" | sort -u >"$tmp/symbols"
diff -u "$tmp/header" "$tmp/symbols" || fail "pqcore.symbols differs from the header"

# ELF packaging invariants.
readelf -d "$shared" | grep -q 'SONAME.*libpqcore_ffi.so.1' \
    || fail "missing SONAME libpqcore_ffi.so.1"
if readelf -d "$shared" | grep -qE 'RPATH|RUNPATH'; then
    fail "shared library must not embed RPATH/RUNPATH"
fi
readelf -d "$shared" | grep -q 'BIND_NOW' || fail "missing BIND_NOW (relro/now)"
readelf -lW "$shared" | grep -q 'GNU_RELRO' || fail "missing GNU_RELRO segment"
if readelf -lW "$shared" | grep -q 'GNU_STACK.*RWE'; then
    fail "stack must not be executable"
fi

# The release artifact must be compiled with panic=abort; the debug profile is
# the unwinding test profile. This reads the actual cfg of the crate build.
release_cfg="$(cargo rustc -q -p pqcore-ffi --release --lib -- --print cfg)"
grep -qx 'panic="abort"' <<<"$release_cfg" \
    || fail "release profile did not compile pqcore-ffi with panic=abort"
debug_cfg="$(cargo rustc -q -p pqcore-ffi --lib -- --print cfg)"
grep -qx 'panic="unwind"' <<<"$debug_cfg" \
    || fail "debug profile unexpectedly did not use panic=unwind"

# Header layout must hold for C11 and C++17 consumers.
cc -std=c11 -Wall -Wextra -Werror -Iinclude -c packaging/abi/pqcore_abi_asserts.c \
    -o "$tmp/abi_asserts.o"
c++ -std=c++17 -Wall -Wextra -Werror -Iinclude -c packaging/abi/pqcore_abi_asserts.cpp \
    -o "$tmp/abi_asserts_cpp.o"

echo "ffi abi check: passed (82 exports, PQCORE_1 list, SONAME, relro/now/noexecstack, no rpath, panic=abort, C11/C++17 layout)"
