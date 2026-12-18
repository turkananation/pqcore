#!/usr/bin/env bash
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root"

crates=(
    pqcore-types pqcore-ct pqcore-hash pqcore-math pqcore-drbg pqcore-registry
    pqcore-secret pqcore-module pqcore-mlkem pqcore-mldsa pqcore-slhdsa
    pqcore-lms pqcore-xmss pqcore-fndsa pqcore-hqc pqcore-platform-wasm
    pqcore-platform-baremetal pqcore-hw-backend
)

for crate in "${crates[@]}"; do
    cargo build -p "$crate" --target riscv32imac-unknown-none-elf --release --locked
done

echo "no-std check: passed (${#crates[@]} crates build for riscv32imac)"
