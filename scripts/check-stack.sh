#!/usr/bin/env bash
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root"

cargo run --release --manifest-path verification/stack/Cargo.toml --locked --offline

echo "stack check: passed (ML-KEM operations within the 64 KiB normative embedded budget)"
