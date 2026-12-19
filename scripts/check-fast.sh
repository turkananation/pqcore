#!/usr/bin/env bash
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root"

# Fast local loop. The full gate (scripts/check.sh) and CI own the expensive
# evidence: portability, Kani, Miri, ctgrind, fuzz campaigns, size, stack,
# SBOM, and reproducible builds.

cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
scripts/check-no-alloc.sh
scripts/check-unsafe.sh
scripts/check-hygiene.sh
cargo run -q -p xtask -- registry-check
cargo run -q -p xtask -- deps

echo "fast check: passed (CI owns the long gates; see docs/TESTING.md)"
