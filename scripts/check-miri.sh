#!/usr/bin/env bash
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root"

toolchain="${PQCORE_MIRI_TOOLCHAIN:-nightly-2026-08-21}"
if ! cargo "+$toolchain" miri --version >/dev/null 2>&1; then
    echo "miri check: Miri is not installed for $toolchain" >&2
    echo "install it with: rustup component add miri rust-src --toolchain $toolchain" >&2
    exit 1
fi

export MIRIFLAGS="-Zmiri-strict-provenance -Zmiri-symbolic-alignment-check"

run() {
    # `--locked` keeps the pinned dependency graph; online resolution lets a
    # fresh runner populate the sparse index instead of failing in `--offline`
    # mode while resolving unrelated workspace members.
    cargo "+$toolchain" miri test --locked "$@"
}

# Boundary and secret-handling crates.
run -p pqcore-ct -p pqcore-secret -p pqcore-types
run -p pqcore-drbg -p pqcore-registry
# The SP 800-185 inner-digest cross-check performs roughly 3,000 sponge
# comparisons and the million-byte SHA3 known-answer test absorbs 1,000
# blocks; interpreted under Miri both are hours, so they are excluded.
run -p pqcore-hash -- \
    --skip inner_digests_match_scalar_sponge \
    --skip sha3_256_million_byte_message_matches_known_answer

# The full Barrett envelope test iterates 16 million values; Miri covers the
# remaining kernel tests.
run -p pqcore-math --test mlkem_kernel -- \
    --skip barrett_reduction_matches_modulo_on_the_supported_envelope
run -p pqcore-math --test mlkem_kernel_trait

# Entropy health/conditioning and fail-closed adapters (mock sources only).
run -p pqcore-entropy --test health --test checked --test windows --test mobile

# ML-KEM containers and negative validation. The 3000-vector corpus is
# intentionally excluded: it is host-only and far beyond Miri's budget.
run -p pqcore-mlkem --test metadata --test validation

# ML-DSA arithmetic, sampling, and packing kernels. Full keygen and signing
# are excluded: the FIPS 204 samplers and rejection loops are far beyond
# Miri's budget. Metadata covers constants and every pre-hash digest.
run -p pqcore-mldsa --test rounding --test sampling --test packing
run -p pqcore-mldsa --test metadata -- \
    --skip keygen_sign_verify_roundtrip --skip hashml_dsa_roundtrip_and_context_bound \
    --skip external_mu_roundtrip_binds_mu

# Module lifecycle without the DRBG/ML-KEM service load.
run -p pqcore-module --test lifecycle

echo "miri check: passed (documented subset, strict provenance)"
