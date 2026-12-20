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
    mlkem-encaps-512
    mlkem-decaps-512
    mlkem-decaps-invalid-512
    mlkem-decaps-768
    mlkem-decaps-invalid-768
    mlkem-decaps-1024
    mlkem-decaps-invalid-1024
    mldsa-ntt
    mldsa-rounding
    mldsa-packing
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
