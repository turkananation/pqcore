#!/usr/bin/env bash
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root"

# Fast local loop and pre-commit hook. The full CI-equivalent gate
# (scripts/check-ci-local.sh) runs on pre-push and owns the expensive
# evidence: tests, rustdoc, portability, Kani, Miri, ctgrind, fuzz campaigns,
# size, stack, SBOM freshness, headers, FFI, and reproducible builds.

git diff --check
git diff --cached --check
cargo fmt --all -- --check
cargo fmt --manifest-path verification/fuzz/Cargo.toml -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
scripts/check-no-alloc.sh
scripts/check-unsafe.sh
scripts/check-hygiene.sh
scripts/check-approved-set.sh
cargo run -q -p xtask -- registry-check
cargo run -q -p xtask -- deps
cargo run -q -p xtask -- sbom --check
cargo check --manifest-path verification/fuzz/Cargo.toml --locked

echo "fast check: passed (pre-push runs scripts/check-ci-local.sh)"
