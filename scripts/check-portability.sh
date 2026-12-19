#!/usr/bin/env bash
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root"

mapfile -t crates < scripts/no-std-crates.txt

for target in wasm32-unknown-unknown thumbv7em-none-eabihf; do
    for crate in "${crates[@]}"; do
        cargo build -p "$crate" --target "$target" --release --locked
    done
done

cargo check --workspace --all-targets --target aarch64-unknown-linux-gnu --locked
cargo check -p pqcore-hash -p pqcore-math -p pqcore-module -p pqcore-mlkem \
    -p pqcore-entropy -p pqcore-mlkem-simd -p pqcore-drbg \
    --target s390x-unknown-linux-gnu --locked

echo "portability check: passed (wasm32, thumbv7em, aarch64 check, s390x check)"
