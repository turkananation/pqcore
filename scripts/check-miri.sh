#!/usr/bin/env bash
# Runs the Miri subset, one named step at a time unless PQCORE_MIRI_STEP is
# unset (then every step runs in sequence). CI runs one job per step so no
# step can exceed the job timeout; every selected test function still runs.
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
# Print each step's wall time so CI logs show where the Miri budget goes.
TIMEFORMAT='miri step: %3R s'

step="${PQCORE_MIRI_STEP:-all}"
ran=0

run() {
    local name="$1"
    shift
    if [[ "$step" != "all" && "$step" != "$name" ]]; then
        return 0
    fi
    ran=$((ran + 1))
    echo "miri check: step $name"
    # `--locked` keeps the pinned dependency graph; online resolution lets a
    # fresh runner populate the sparse index instead of failing in `--offline`
    # mode while resolving unrelated workspace members.
    time cargo "+$toolchain" miri test --locked "$@"
}

# Every selected test function runs: no `--skip` filters are used. Where a
# full cryptographic workload exceeds Miri's interpreter budget, the test
# scales its loop counts or chooses a bounded validation path under
# `cfg(miri)`; the full workload still runs on all normal targets. The
# 3000-vector ML-KEM corpus and other vector corpora remain host-only tests
# outside this Miri job.
#
# Boundary and secret-handling crates.
run boundary -p pqcore-ct -p pqcore-secret -p pqcore-types
run drbg -p pqcore-drbg -p pqcore-registry
# Hash tests scale the SP 800-185 digest matrix, million-byte absorb, and
# streaming/rate-boundary matrices under Miri; every test still executes.
run hash -p pqcore-hash
# The ML-KEM kernel tests scale the full Barrett envelope and exercise all
# remaining field, NTT, encoding, and sampling kernels.
run math-kernel -p pqcore-math --test mlkem_kernel
run math-trait -p pqcore-math --test mlkem_kernel_trait

# Entropy health/conditioning and fail-closed adapters (mock sources only).
run entropy -p pqcore-entropy --test health --test checked --test windows --test mobile

# ML-KEM containers and negative validation. Under Miri validation/error
# paths use synthetic keys instead of full keygen/encaps/decaps.
run mlkem -p pqcore-mlkem --test metadata --test validation

# ML-DSA arithmetic, sampling, and packing kernels plus metadata. Under Miri
# the metadata roundtrip tests exercise key/signature validation and error
# paths instead of the full FIPS 204 keygen/sign roundtrips.
run mldsa -p pqcore-mldsa --test rounding --test sampling --test packing --test metadata

# Module lifecycle. Under Miri the self-test CAST set is reduced to the hash,
# HMAC, and DRBG CASTs (see pqcore-module::self_test::SELF_TEST_COUNT); the
# lattice CASTs have their own Miri steps above and run in full on normal
# targets.
run module -p pqcore-module --test lifecycle

if [[ "$ran" -eq 0 ]]; then
    echo "miri check: unknown step $step" >&2
    exit 1
fi
echo "miri check: passed ($ran step(s): all selected test functions executed, loops scaled under cfg(miri), strict provenance)"
