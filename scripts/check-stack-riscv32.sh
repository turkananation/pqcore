#!/usr/bin/env bash
# Measures the RV32IMAC stack high-water of ML-DSA-87 verification.
#
# The probe in verification/stack-riscv32 paints its stack region and runs one
# verification under qemu-system-riscv32. The reported number is an operational
# upper bound including the probe's own frames; it is not a timing or
# side-channel measurement.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
budget=$((48 * 1024))
probe="$root/verification/stack-riscv32"
elf="$probe/target/riscv32imac-unknown-none-elf/release/pqcore-stack-riscv32"

command -v qemu-system-riscv32 >/dev/null || {
    echo "stack-riscv32: qemu-system-riscv32 is required" >&2
    exit 1
}

run() {
    (cd "$probe" && cargo build --release --offline --locked "$@" >/dev/null)
    timeout 120 qemu-system-riscv32 \
        -machine virt \
        -bios none \
        -kernel "$elf" \
        -nographic \
        -monitor none
}

control="$(run --features control | sed -n 's/.*high-water = \([0-9]*\) B.*/\1/p')"
measured="$(run | sed -n 's/.*high-water = \([0-9]*\) B.*/\1/p')"

if [[ -z "$control" || -z "$measured" ]]; then
    echo "stack-riscv32: could not parse the probe output" >&2
    exit 1
fi

echo "stack-riscv32: control (no verify) high-water = $control B"
echo "stack-riscv32: ML-DSA-87 verify high-water = $measured B (target $budget B)"

if (( measured > budget )); then
    echo "stack-riscv32: EXCEEDS the $budget B target" >&2
    exit 1
fi
echo "stack-riscv32: passed"
