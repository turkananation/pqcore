#!/usr/bin/env bash
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root"

if ! command -v valgrind >/dev/null 2>&1; then
    echo "ctgrind check: valgrind is required" >&2
    exit 1
fi

harness="verification/ct"
export RUSTFLAGS="-C relocation-model=static -C link-arg=-no-pie"

scenarios=(
    primitives
    hmac
    hmac-sha512
    sha3
    sha512
    shake
    shake-incremental
    simd
    keccak-simd
    mlkem-keygen-512
    mlkem-keygen-768
    mlkem-keygen-1024
    mlkem-encaps-512
    mlkem-decaps-512
    mlkem-decaps-invalid-512
    mlkem-decaps-768
    mlkem-decaps-invalid-768
    mlkem-decaps-1024
    mlkem-decaps-invalid-1024
    mlkem-kernel
    mlkem-public-validation
    mldsa-ntt
    mldsa-simd
    mldsa-hw-software
    mldsa-rounding
    mldsa-packing
    mldsa-keygen-pack
    mldsa-sign-pack
    mldsa-w1-encode
    mldsa-expand-mask
    mldsa-keygen-public
    mldsa-verify-44
    mldsa-verify-65
    mldsa-verify-87
    slhdsa-kernel
    mlkem-hw-software
    hqc-kernel
    hqc-simd
    hqc-hw-software
    fndsa-kernel
    fndsa-hash
    lms-kernel
    lms-simd-kernel
    xmss-kernel
    xmss-simd-kernel
)

for profile in debug release; do
    if [[ "$profile" == "release" ]]; then
        cargo build --release --manifest-path "$harness/Cargo.toml" --locked --offline
        binary="$harness/target/release/pqcore-ct-harness"
    else
        cargo build --manifest-path "$harness/Cargo.toml" --locked --offline
        binary="$harness/target/debug/pqcore-ct-harness"
    fi
    for scenario in "${scenarios[@]}"; do
        valgrind --tool=memcheck --error-exitcode=1 --track-origins=yes \
            --leak-check=no "$binary" "$scenario"
    done
done

echo "ctgrind check: passed (${#scenarios[@]} scenarios x 2 profiles, no secret-dependent branches)"
