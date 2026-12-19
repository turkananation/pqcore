#!/usr/bin/env bash
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root"

export RUSTFLAGS="-C relocation-model=static -C link-arg=-no-pie"
cargo build --release --manifest-path verification/ct/Cargo.toml --locked --offline

binary="verification/ct/target/release/pqcore-ct-harness"
out="target/ct-disasm"
mkdir -p "$out"

patterns='pqcore_ct::|pqcore_math::mlkem|pqcore_mlkem::|pqcore_hash::keccak|pqcore_hash::hmac|pqcore_hash::sha2'
objdump -d --demangle "$binary" \
    | awk -v patterns="$patterns" '
        /^[0-9a-f]+ <.*>:$/ { keep = ($0 ~ patterns) }
        keep { print }
    ' > "$out/secret-paths.txt"

echo "ct disassembly written to $out/secret-paths.txt"
echo "review it against docs/CT_REVIEW.md; this script does not decide anything"
