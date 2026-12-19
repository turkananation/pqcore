#!/usr/bin/env bash
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root"

mapfile -t crates < scripts/no-std-crates.txt

for crate in "${crates[@]}"; do
    cargo build -p "$crate" --target riscv32imac-unknown-none-elf --release --locked
done

echo "no-std check: passed (${#crates[@]} crates build for riscv32imac)"
