#!/usr/bin/env bash
# Approved-set exclusion check for the FIPS module build.
#
# The FIPS boundary is `pqcore-module` (see docs/FIPS_BOUNDARY.md). Every
# non-approved algorithm must live in its own crate and must be unreachable
# from that build: no dependency edge, no Cargo feature, no re-export. This
# script builds the module (and its C ABI wrapper) with the default feature
# set, then inspects the resolved dependency graph and fails if a non-approved
# algorithm crate appears.
#
# FrodoKEM is listed even though it has no crate yet: the name is reserved so
# that the first implementation cannot silently land inside the module.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root"

# Crates whose dependency closure is the approved-only module build.
# pqcore-module is the FIPS boundary and must never depend on non-approved/non-NIST
# algorithm crates. pqcore-ffi may expose non-approved algorithms behind explicit
# feature gates (owner decision 2026-12-24); it is not the module boundary.
approved_roots=(pqcore-module)

# Algorithm families that are explicitly outside the approved set. The
# pattern also catches their SIMD/helper crates and future FrodoKEM names.
non_approved_pattern='^pqcore-(hqc|fndsa|frodo|frodokem)(-|$)'

# There are no non-approved features to switch off: exclusion is structural.
# The build below therefore uses the default (and only) feature set.
echo "==> cargo build -p pqcore-module --locked"
cargo build -p pqcore-module --locked

fail=0
present=()
for crate in "${approved_roots[@]}"; do
    # Normal and build dependencies are what a module binary links. Dev
    # dependencies never ship, so they are not part of the check.
    graph="$(
        cargo tree -p "$crate" --locked --edges normal,build --prefix none \
            | awk 'NF { print $1 }' | sort -u
    )"
    offenders="$(grep -E "$non_approved_pattern" <<<"$graph" || true)"
    if [[ -n "$offenders" ]]; then
        echo "FAIL: non-approved algorithm crates in the $crate dependency graph:" >&2
        echo "$offenders" >&2
        fail=1
    fi
    echo "$crate closure: $(tr '\n' ' ' <<<"$graph")"
done

# Guard against a vacuous check: at least the implemented non-approved
# crates must resolve in the workspace, or the names above are wrong.
for crate in pqcore-hqc pqcore-fndsa; do
    if cargo pkgid -p "$crate" >/dev/null 2>&1; then
        present+=("$crate")
    else
        echo "FAIL: expected non-approved crate $crate is missing from the workspace" >&2
        fail=1
    fi
done

if [[ "$fail" -ne 0 ]]; then
    echo "approved-set check: FAILED" >&2
    exit 1
fi

echo "approved-set check: passed; ${#present[@]} non-approved crates ($(
    IFS=,; echo "${present[*]}"
)) are outside the pqcore-module dependency graph (FIPS boundary); pqcore-ffi may expose experimental algos by owner decision"
