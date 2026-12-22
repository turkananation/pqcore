#!/usr/bin/env bash
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root"

seconds="${PQCORE_FUZZ_SECONDS:-60}"
export ASAN_OPTIONS="detect_odr_violation=0"

# The ASAN link uses clang, which does not search GCC's private library
# directory. Derive that directory from the host C compiler when the caller
# has not provided a library path.
if [[ -z "${LIBRARY_PATH:-}" ]]; then
    stdcpp="$(cc -print-file-name=libstdc++.so 2>/dev/null || true)"
    if [[ -n "$stdcpp" && -e "$stdcpp" ]]; then
        export LIBRARY_PATH="$(dirname "$stdcpp")"
    fi
fi
export RUSTFLAGS="-Cpasses=sancov-module -Cllvm-args=-sanitizer-coverage-level=4 \
-Cllvm-args=-sanitizer-coverage-inline-8bit-counters \
-Cllvm-args=-sanitizer-coverage-pc-table \
-Cllvm-args=-sanitizer-coverage-trace-compares --cfg fuzzing \
-Cllvm-args=-simplifycfg-branch-fold-threshold=0 -Zsanitizer=address \
-Cllvm-args=-sanitizer-coverage-stack-depth -Cdebug-assertions \
-Ccodegen-units=1"

default_targets=(
    hash_sponge
    ntt_kernel
    hqc_keygen
    hqc_encaps
    hqc_decaps
    mlkem_decaps
    mlkem_keygen
    mlkem_encaps
    shake_incremental
    mldsa_keygen
    mldsa_sign
    mldsa_verify
    mldsa_decoding
    lms_verify
    hss_verify
    xmss_verify
    xmssmt_verify
    hbs_state_decode
    ffi_pointers
    ffi_services
)

# Optional arguments select a subset of the default targets, for example
# `scripts/run-fuzz-campaigns.sh mlkem_decaps shake_incremental`.
if [[ "$#" -gt 0 ]]; then
    targets=("$@")
else
    targets=("${default_targets[@]}")
fi

build_args=()
for target in "${targets[@]}"; do
    build_args+=(--bin "$target")
done

cargo +nightly-2026-08-21 build --manifest-path verification/fuzz/Cargo.toml \
    --target x86_64-unknown-linux-gnu --release \
    "${build_args[@]}"

for target in "${targets[@]}"; do
    "verification/fuzz/target/x86_64-unknown-linux-gnu/release/$target" \
        "-max_total_time=$seconds"
done

# FN-DSA is an experimental crate with its own fuzz workspace; run its targets
# with the same instrumented flags so no fuzz target is left out of the gate.
fndsa_campaign() {
    local fuzz_dir="crates/algos/experimental/pqcore-fndsa/fuzz"
    [[ -f "$fuzz_dir/Cargo.toml" ]] || return 0
    local fndsa_targets=(verify_512 decode_signature hash_to_point)
    local build_args=()
    local target
    for target in "${fndsa_targets[@]}"; do
        build_args+=(--bin "$target")
    done
    cargo +nightly-2026-08-21 build --manifest-path "$fuzz_dir/Cargo.toml" \
        --target x86_64-unknown-linux-gnu --release "${build_args[@]}"
    for target in "${fndsa_targets[@]}"; do
        "$fuzz_dir/target/x86_64-unknown-linux-gnu/release/$target" \
            "-max_total_time=$seconds"
    done
}

if [[ "$#" -eq 0 ]]; then
    fndsa_campaign
fi

echo "fuzz campaigns: passed ($seconds seconds per target)"
