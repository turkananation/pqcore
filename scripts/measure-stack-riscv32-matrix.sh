#!/usr/bin/env bash
# Measures the RV32IMAC stack high-water of the PQCore operation matrix.
#
# Each operation is a separate probe build (one Cargo feature each) run under
# qemu-system-riscv32. The printed number includes the probe's own frames; it
# is an operational upper bound, not an exact frame size and not a timing or
# side-channel claim.
#
# Usage: scripts/measure-stack-riscv32-matrix.sh [op ...]
# Without arguments every operation below is measured.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
probe="$root/verification/stack-riscv32"
elf="$probe/target/riscv32imac-unknown-none-elf/release/pqcore-stack-riscv32"

ops=(
    mldsa44-keygen mldsa44-sign
    mldsa65-keygen mldsa65-sign
    mldsa87-keygen mldsa87-sign mldsa87-verify
    slhdsa128f-sign
    hqc128-keygen hqc128-decaps hqc256-decaps
    fndsa512-keygen fndsa512-sign
    fndsa1024-keygen fndsa1024-sign
)
if (($# > 0)); then
    ops=("$@")
fi

command -v qemu-system-riscv32 >/dev/null || {
    echo "stack-riscv32: qemu-system-riscv32 is required" >&2
    exit 1
}

for op in "${ops[@]}"; do
    (cd "$probe" && cargo build --release --offline --locked \
        --no-default-features --features "$op" >/dev/null)
    output="$(timeout 900 qemu-system-riscv32 \
        -machine virt \
        -bios none \
        -kernel "$elf" \
        -nographic \
        -monitor none)"
    printf '%s\n' "$output" | sed -n "s/.*$op: high-water = \([0-9]*\) B/$op \1/p"
done
