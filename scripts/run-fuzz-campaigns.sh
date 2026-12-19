#!/usr/bin/env bash
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root"

seconds="${PQCORE_FUZZ_SECONDS:-60}"
export ASAN_OPTIONS="detect_odr_violation=0"
export RUSTFLAGS="-Cpasses=sancov-module -Cllvm-args=-sanitizer-coverage-level=4 \
-Cllvm-args=-sanitizer-coverage-inline-8bit-counters \
-Cllvm-args=-sanitizer-coverage-pc-table \
-Cllvm-args=-sanitizer-coverage-trace-compares --cfg fuzzing \
-Cllvm-args=-simplifycfg-branch-fold-threshold=0 -Zsanitizer=address \
-Cllvm-args=-sanitizer-coverage-stack-depth -Cdebug-assertions \
-Ccodegen-units=1"

cargo +nightly-2026-08-21 build --manifest-path verification/fuzz/Cargo.toml \
    --target x86_64-unknown-linux-gnu --release \
    --bin mlkem_decaps --bin shake_incremental

for target in mlkem_decaps shake_incremental; do
    "verification/fuzz/target/x86_64-unknown-linux-gnu/release/$target" \
        "-max_total_time=$seconds"
done

echo "fuzz campaigns: passed ($seconds seconds per target)"
