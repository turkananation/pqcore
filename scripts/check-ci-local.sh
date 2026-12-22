#!/usr/bin/env bash
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root"

# Local mirror of .github/workflows/ci.yml. Every CI job that can execute on
# this host runs here; missing tools fail the gate instead of skipping. This
# script is invoked by .githooks/pre-push, so a failing check blocks the push.

export PATH="$HOME/.cargo/bin:$HOME/.kani/kani-0.68.0/bin:$PATH"
# sccache and similar wrappers break kani-compiler.
unset RUSTC_WRAPPER RUSTC_WORKSPACE_WRAPPER

expected_nightly="${PQCORE_NIGHTLY_TOOLCHAIN:-nightly-2026-08-21}"
expected_targets=(
    riscv32imac-unknown-none-elf
    wasm32-unknown-unknown
    thumbv7em-none-eabihf
    aarch64-unknown-linux-gnu
    s390x-unknown-linux-gnu
)

fail() {
    echo "ci-local: $*" >&2
    exit 1
}

need_cmd() {
    command -v "$1" >/dev/null 2>&1 || fail "missing required tool '$1' (install it before pushing)"
}

preflight() {
    need_cmd rustup
    need_cmd cargo
    need_cmd rustc
    need_cmd cc
    need_cmd c++
    need_cmd git

    local active
    active="$(rustup show active-toolchain | awk '{print $1}')"
    case "$active" in
        1.100.0-*) ;;
        *) fail "active Rust toolchain is '$active', expected 1.100.0 from rust-toolchain.toml" ;;
    esac

    local installed
    installed="$(rustup target list --installed)"
    local target
    for target in "${expected_targets[@]}"; do
        grep -qx "$target" <<<"$installed" \
            || fail "missing Rust target '$target' (run: rustup target add $target)"
    done

    local version
    need_cmd cbindgen
    version="$(cbindgen --version 2>&1)" || fail "cbindgen is not runnable"
    [[ "$version" == *"0.29.4"* ]] \
        || fail "cbindgen 0.29.4 is required (found: $version)"

    need_cmd cargo-deny
    version="$(cargo-deny --version 2>&1)" || fail "cargo-deny is not runnable"
    [[ "$version" == *"0.22.3"* ]] \
        || fail "cargo-deny 0.22.3 is required (found: $version)"

    need_cmd valgrind
    valgrind --version >/dev/null 2>&1 \
        || fail "valgrind is required for ctgrind and the timing shim headers"

    version="$(cargo kani --version 2>&1)" || fail "Kani is not runnable"
    [[ "$version" == *"Kani Rust Verifier 0.68.0"* ]] \
        || fail "Kani 0.68.0 is required (found: $version; run scripts/install-kani.sh and add \$HOME/.kani/kani-0.68.0/bin to PATH)"

    local toolchains
    toolchains="$(rustup toolchain list)" || fail "rustup toolchain list failed"
    [[ "$toolchains" == *"$expected_nightly-"* ]] \
        || fail "nightly toolchain $expected_nightly is required for Miri and fuzz campaigns"
    cargo "+${expected_nightly}" miri --version >/dev/null 2>&1 \
        || fail "Miri is not installed for $expected_nightly (run: rustup +$expected_nightly component add miri rust-src)"
    rustup run "$expected_nightly" rustc --version >/dev/null 2>&1 \
        || fail "nightly compiler $expected_nightly is not usable"

    echo "ci-local: preflight tools and targets OK"
}

run_step() {
    local label="$1"
    shift
    echo
    echo "==> $label"
    if ! "$@"; then
        echo "ci-local: FAILED: $label" >&2
        exit 1
    fi
}

check_hygiene() {
    scripts/check-no-alloc.sh
    scripts/check-unsafe.sh
    scripts/check-hygiene.sh
}

check_kani() {
    local crate
    for crate in pqcore-math pqcore-hash pqcore-ct pqcore-secret pqcore-mldsa \
        pqcore-slhdsa pqcore-fndsa pqcore-lms pqcore-xmss; do
        echo "-- cargo kani -p $crate"
        cargo kani -p "$crate"
    done
    echo "-- cargo kani -p pqcore-hqc -Z stubbing"
    cargo kani -p pqcore-hqc -Z stubbing
}

preflight
if [[ "${1:-}" == "--preflight" ]]; then
    echo "ci-local: preflight only passed"
    exit 0
fi

run_step "git diff hygiene" bash -c 'git diff --check && git diff --cached --check'
run_step "Format workspace" cargo fmt --all -- --check
run_step "Format fuzz manifest" cargo fmt --manifest-path verification/fuzz/Cargo.toml -- --check
run_step "Clippy (-D warnings)" cargo clippy --workspace --all-targets --locked -- -D warnings
run_step "Source hygiene (no-alloc, unsafe inventory, lint suppressions)" check_hygiene
run_step "Registry check" cargo run -q -p xtask -- registry-check
run_step "Dependency edges" cargo run -q -p xtask -- deps
run_step "Hardware lint" cargo run -q -p xtask -- hw-lint
run_step "SBOM freshness" cargo run -q -p xtask -- sbom --check
run_step "Fuzz targets compile" cargo check --manifest-path verification/fuzz/Cargo.toml --locked
run_step "C header contract" scripts/check-headers.sh
run_step "Tests (workspace all targets)" cargo test --workspace --all-targets --locked
run_step "Doc tests" cargo test --workspace --doc --locked
run_step "Rustdoc (-D warnings)" env RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --locked
run_step "RISC-V no_std matrix" scripts/check-no-std.sh
run_step "Portability" scripts/check-portability.sh
run_step "Size budgets" scripts/check-size.sh
run_step "Stack measurement" scripts/check-stack.sh
run_step "FFI C smoke" scripts/check-ffi-smoke.sh
if [[ -d ../pqverify && -d ../pqforge_hal && -d ../pqfoundry ]]; then
    run_step "Cross-repo conformance" cargo test --release --manifest-path verification/conformance/Cargo.toml
else
    echo "-- cross-repo conformance not run: sibling pqverify/pqforge_hal/pqfoundry checkouts are required"
fi
run_step "Reproducible FFI build" scripts/check-reproducible.sh
run_step "cargo-deny" cargo deny check
run_step "ctgrind" scripts/check-ctgrind.sh
run_step "ct counts (Callgrind)" scripts/check-ct-counts.sh
run_step "Kani (every crate with harnesses)" check_kani
run_step "Miri" scripts/check-miri.sh
run_step "Bounded fuzz campaigns" scripts/run-fuzz-campaigns.sh
run_step "Timing statistics" \
    cargo run --release --bin timing --manifest-path verification/ct/Cargo.toml --locked

echo
echo "ci-local: all gates passed"
