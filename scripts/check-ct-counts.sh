#!/usr/bin/env bash
# Deterministic instruction/branch-count comparison across secret classes.
#
# Runs the `counts` harness under Valgrind Callgrind with branch simulation.
# The harness toggles collection around the measured operation, so setup and
# teardown are excluded. Gated scenarios must produce identical Ir, Bc, and Bi
# counts for every variant; recorded scenarios are printed but not gated
# because their variability is intentional (rejection sampling, signing) or
# their inputs are public (verification).
#
# This is dynamic evidence for the exercised inputs, not a proof.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root"

if ! command -v valgrind >/dev/null 2>&1; then
    echo "ct counts check: valgrind is required" >&2
    exit 1
fi

export RUSTFLAGS="-C relocation-model=static -C link-arg=-no-pie"
cargo build --release --manifest-path verification/ct/Cargo.toml \
    --locked --offline --bin counts

binary="verification/ct/target/release/counts"
out="target/ct-counts"
rm -rf "$out"
mkdir -p "$out"

# scenario:variant,variant,...
# Gated: secret values vary, public inputs are fixed, and the operation is
# claimed constant time.
gated=(
    "sha3:0,1,2"
    "hmac:0,1,2"
    "shake:0,1,2"
    "mlkem-ntt:0,1,2"
    "mlkem-cbd:0,1,2"
    "mlkem-keygen:0,1,2"
    "mlkem-decaps:0,1,2"
    "mldsa-ntt:0,1,2"
    "mldsa-rounding:0,1,2"
    "mldsa-packing:0,1,2"
    "mlkem-simd-ntt:0,1,2"
    "mldsa-simd-kernel:0,1,2"
    "slhdsa-simd-kernel:0,1,2"
    "mlkem-hw-kernel:0,1,2"
    "hqc-kernel:0,1,2"
    "hqc-simd-kernel:0,1,2"
    "fndsa-simd-kernel:0,1,2"
    "lms-kernel:0,1,2"
    "lms-simd-kernel:0,1,2"
    "xmss-kernel:0,1,2"
    "xmss-simd-kernel:0,1,2"
)

# Recorded: counts are reported for the record but differences are expected.
recorded=(
    "mldsa-expand-mask:0,1,2"
    "mldsa-keygen:0,1,2"
    "mldsa-sign:0,1,2"
    "mldsa-verify:0,1,2"
)

# Reads the `events:` header and `summary:` line of a Callgrind output file and
# prints the Ir, Bc, and Bi totals in a stable order.
summary() {
    awk '
        /^events:/ {
            for (i = 2; i <= NF; i++) position[$i] = i - 1
            next
        }
        /^summary:/ {
            for (i = 2; i <= NF; i++) total[i - 1] = $i
            split("Ir Bc Bi", metrics, " ")
            line = ""
            for (m = 1; m <= 3; m++) {
                name = metrics[m]
                value = (name in position) ? total[position[name]] : 0
                line = line sprintf("%s=%s ", name, value)
            }
            print line
        }
    ' "$1"
}

run_case() {
    local scenario="$1" variant="$2"
    local file="$out/$scenario-$variant.callgrind"
    valgrind --tool=callgrind --collect-atstart=no --branch-sim=yes \
        --callgrind-out-file="$file" "$binary" "$scenario" "$variant" \
        >"$out/$scenario-$variant.stdout" 2>"$out/$scenario-$variant.stderr"
    summary "$file"
}

failed=0
for entry in "${gated[@]}"; do
    scenario="${entry%%:*}"
    variants="${entry#*:}"
    reference=""
    for variant in ${variants//,/ }; do
        counts="$(run_case "$scenario" "$variant")"
        printf '  gated    %-22s variant %s: %s\n' "$scenario" "$variant" "$counts"
        if [[ -z "$reference" ]]; then
            reference="$counts"
        elif [[ "$counts" != "$reference" ]]; then
            printf 'ct counts check: MISMATCH %s variant %s\n  reference: %s\n  observed:  %s\n' \
                "$scenario" "$variant" "$reference" "$counts" >&2
            failed=1
        fi
    done
done

for entry in "${recorded[@]}"; do
    scenario="${entry%%:*}"
    variants="${entry#*:}"
    for variant in ${variants//,/ }; do
        counts="$(run_case "$scenario" "$variant")"
        printf '  recorded %-22s variant %s: %s\n' "$scenario" "$variant" "$counts"
    done
done

if [[ "$failed" -ne 0 ]]; then
    echo "ct counts check: failed" >&2
    exit 1
fi
echo "ct counts check: passed (${#gated[@]} gated scenarios with identical Ir/Bc/Bi, ${#recorded[@]} recorded)"
