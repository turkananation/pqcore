#!/usr/bin/env bash
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root"

# Recalibrated after SP 800-185 (cSHAKE/KMAC/TupleHash/ParallelHash) and the
# portable four-way multibuffer driver landed in pqcore-hash: measured 37017 B
# for riscv32imac with LTO off (up 2192 B over 34825 B for the batched SHA-256,
# SHA-512 and SHAKE256 entry points). The budget stays a hard cap; it is not
# removed.
hash_budget="${PQCORE_HASH_TEXT_BUDGET_BYTES:-38912}"
math_budget="${PQCORE_MATH_TEXT_BUDGET_BYTES:-8192}"
# Raised from 40960 B to 65536 B when the owner-approved SLH-DSA ABI expansion
# wired all twelve FIPS 205 parameter sets into pqcore-module: measured
# 60898 B for riscv32imac. It stays a hard cap (about 4.5 KiB of headroom), not
# a target; see docs/HANDOVER_REMEDIATION.md.
module_budget="${PQCORE_MODULE_TEXT_BUDGET_BYTES:-65536}"
drbg_budget="${PQCORE_DRBG_TEXT_BUDGET_BYTES:-4096}"
mlkem_budget="${PQCORE_MLKEM_TEXT_BUDGET_BYTES:-20480}"
entropy_budget="${PQCORE_ENTROPY_TEXT_BUDGET_BYTES:-4096}"
simd_budget="${PQCORE_SIMD_TEXT_BUDGET_BYTES:-8192}"
artifact_dir="$root/target/size-check"

size_tool="${SIZE_TOOL:-size}"
if ! command -v "$size_tool" >/dev/null 2>&1; then
    echo "size check: '$size_tool' is required" >&2
    exit 1
fi

rm -rf "$artifact_dir"
mkdir -p "$artifact_dir"

check_crate() {
    local crate="$1"
    local object_name="$2"
    local budget_bytes="$3"
    local object="$artifact_dir/$object_name.o"

    rm -f "$object"
    CARGO_TARGET_DIR="$artifact_dir" CARGO_PROFILE_RELEASE_LTO=false cargo rustc \
        -p "$crate" --target riscv32imac-unknown-none-elf --release --locked --lib -- \
        --emit="obj=$object"

    if [[ ! -f "$object" ]]; then
        echo "size check: expected object was not produced: $object" >&2
        exit 1
    fi

    read -r text_bytes data_bytes bss_bytes < <(
        "$size_tool" "$object" | awk 'NR == 2 { print $1, $2, $3 }'
    )

    if [[ -z "${text_bytes:-}" ]]; then
        echo "size check: could not parse section sizes for $crate" >&2
        exit 1
    fi

    echo "size check: crate=$crate text=${text_bytes} B data=${data_bytes} B bss=${bss_bytes} B budget=${budget_bytes} B"
    if (( text_bytes > budget_bytes )); then
        echo "size check: $crate text section exceeds budget by $((text_bytes - budget_bytes)) bytes" >&2
        exit 1
    fi
}

check_crate pqcore-hash pqcore_hash-riscv32imac "$hash_budget"
check_crate pqcore-math pqcore_math-riscv32imac "$math_budget"
check_crate pqcore-drbg pqcore_drbg-riscv32imac "$drbg_budget"
check_crate pqcore-mlkem pqcore_mlkem-riscv32imac "$mlkem_budget"
check_crate pqcore-entropy pqcore_entropy-riscv32imac "$entropy_budget"
check_crate pqcore-mlkem-simd pqcore_mlkem_simd-riscv32imac "$simd_budget"
check_crate pqcore-module pqcore_module-riscv32imac "$module_budget"
echo "size check: passed"
