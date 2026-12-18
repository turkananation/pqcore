#!/usr/bin/env bash
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root"

hash_budget="${PQCORE_HASH_TEXT_BUDGET_BYTES:-20480}"
math_budget="${PQCORE_MATH_TEXT_BUDGET_BYTES:-4096}"
module_budget="${PQCORE_MODULE_TEXT_BUDGET_BYTES:-8192}"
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
check_crate pqcore-module pqcore_module-riscv32imac "$module_budget"
echo "size check: passed"
