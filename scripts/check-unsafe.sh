#!/usr/bin/env bash
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root"

# PQC-RES-001: unsafe is allowed only in pqcore-secret, platform crates,
# pqcore-ffi (the C ABI boundary, including its callback and LMS/ML-KEM/ML-DSA
# FFI modules), pqcore-abi's declaration-only entropy callback type, and the
# isolated `intrinsics` modules of the explicit-SIMD backends, with an
# inventory. pqcore-platform-std has one inventoried Windows CNG call; every
# other crate stays unsafe-free.
boundary_crates=("pqcore-secret" "pqcore-ffi" "pqcore-platform-std")

# Explicit-SIMD crates: `unsafe` is confined to src/intrinsics/ with SAFETY
# comments and safe wrappers; the rest of each crate stays safe. Their lib.rs
# therefore does not carry the crate-level forbid attribute.
intrinsics_crates=("pqcore-keccak-simd" "pqcore-hash-simd" "pqcore-mlkem-simd" "pqcore-mldsa-simd" "pqcore-hqc-simd")

is_intrinsics_crate() {
    local name="$1"
    local crate
    for crate in "${intrinsics_crates[@]}"; do
        if [[ "$name" == "$crate" ]]; then
            return 0
        fi
    done
    return 1
}

is_boundary_crate() {
    local name="$1"
    local boundary
    for boundary in "${boundary_crates[@]}"; do
        if [[ "$name" == "$boundary" ]]; then
            return 0
        fi
    done
    return 1
}

is_allowed_location() {
    local location="$1"
    case "$location" in
        crates/secret/pqcore-secret/src/lib.rs:*|\
        crates/ffi/pqcore-ffi/src/*|\
        crates/ffi/pqcore-ffi/tests/*|\
        crates/core/pqcore-abi/src/entropy.rs:*|\
        crates/core/pqcore-abi/tests/*|\
        crates/platform/pqcore-platform-std/src/windows.rs:*|\
        crates/simd/pqcore-keccak-simd/src/intrinsics/*|\
        crates/simd/pqcore-hash-simd/src/intrinsics/*|\
        crates/simd/pqcore-mlkem-simd/src/intrinsics/*|\
        crates/simd/pqcore-mldsa-simd/src/intrinsics/*|\
        crates/simd/pqcore-hqc-simd/src/intrinsics/*)
            return 0
            ;;
        *)
            return 1
            ;;
    esac
}

status=0

while IFS= read -r -d '' manifest; do
    crate_dir="$(dirname "$manifest")"
    crate_name="$(basename "$crate_dir")"
    lib="$crate_dir/src/lib.rs"
    if [[ ! -f "$lib" ]]; then
        echo "missing library root: $lib" >&2
        status=1
        continue
    fi
    if is_boundary_crate "$crate_name" || is_intrinsics_crate "$crate_name"; then
        continue
    fi
    if ! grep -q '^#!\[forbid(unsafe_code)\]' "$lib"; then
        echo "missing #![forbid(unsafe_code)]: $lib" >&2
        status=1
    fi
done < <(find crates -mindepth 2 -maxdepth 4 -name Cargo.toml -print0 | sort -z)

for intrinsics_file in $(find crates/simd/pqcore-keccak-simd/src/intrinsics \
    crates/simd/pqcore-hash-simd/src/intrinsics \
    crates/simd/pqcore-mlkem-simd/src/intrinsics \
    crates/simd/pqcore-mldsa-simd/src/intrinsics \
    crates/simd/pqcore-hqc-simd/src/intrinsics -name '*.rs' | sort); do
    if grep -qE '\bunsafe\b' "$intrinsics_file" && ! grep -q '// SAFETY:' "$intrinsics_file"; then
        echo "missing SAFETY documentation: $intrinsics_file" >&2
        status=1
    fi
done

for required in crates/secret/pqcore-secret/src/lib.rs crates/ffi/pqcore-ffi/src/ffi.rs; do
    if [[ ! -f "$required" ]]; then
        echo "missing isolated unsafe boundary: $required" >&2
        status=1
    elif ! grep -q '// SAFETY:' "$required"; then
        echo "missing SAFETY documentation in $required" >&2
        status=1
    fi
done

matches="$(grep -rnE '\bunsafe\b' crates --include='*.rs' || true)"
code_matches="$(printf '%s\n' "$matches" | grep -vE '^[^:]+:[0-9]+:[[:space:]]*//' || true)"

while IFS= read -r line; do
    [[ -z "$line" ]] && continue
    if ! is_allowed_location "$line"; then
        echo "unsafe code outside an allowlisted boundary: $line" >&2
        status=1
    fi
done <<< "$code_matches"

if [[ "$status" -eq 0 ]]; then
    echo "unsafe check: passed (forbid unsafe elsewhere; inventoried secret and FFI boundaries)"
fi
exit "$status"
