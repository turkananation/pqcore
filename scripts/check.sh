#!/usr/bin/env bash
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root"

cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --all-targets --locked
cargo test --workspace --doc --locked
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --locked
scripts/check-no-std.sh
scripts/check-no-alloc.sh
scripts/check-unsafe.sh
scripts/check-hygiene.sh
scripts/check-size.sh
scripts/check-stack.sh
scripts/check-portability.sh
scripts/check-headers.sh
scripts/check-ffi-smoke.sh
scripts/check-ctgrind.sh
scripts/check-reproducible.sh
cargo run -p xtask -- registry-check
cargo run -p xtask -- deps
cargo run -p xtask -- hw-lint
cargo run -p xtask -- sbom --check
cargo deny check
cargo check --manifest-path verification/fuzz/Cargo.toml --locked

echo "check: all local gates passed"
