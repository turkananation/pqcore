#!/usr/bin/env bash
set -euo pipefail

# Deterministic Callgrind gates for the explicit-SIMD backends.
#
# - pqcore-mlkem-simd: every AVX2 kernel operation must have Ir and Bc at or
#   below the portable implementation.
# - pqcore-keccak-simd: the x4 permutation must be strictly cheaper per state
#   than the scalar permutation.
#
# Both gates are instruction-count comparisons, never wall-clock time.

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root"

if ! command -v valgrind >/dev/null 2>&1; then
    echo "simd counts: valgrind is required" >&2
    exit 1
fi

export CARGO_PROFILE_RELEASE_DEBUG=false

cargo run --release -p pqcore-keccak-simd --features bench --bin keccak_bench --offline -- gate
cargo run --release -p pqcore-mlkem-simd --features bench --bin mlkem_bench --offline -- gate

echo "simd counts: passed (keccak x4 and ML-KEM AVX2 Ir/Bc gates)"
