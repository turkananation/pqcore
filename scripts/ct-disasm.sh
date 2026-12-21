#!/usr/bin/env bash
# Extracts demangled disassembly of secret-path symbols for manual review.
#
# x86_64 uses the full ct harness binary (every parameter set) plus the
# no_std cross corpus, so the newer algorithm crates that the harness does not
# link are still reviewed on the host target. The other targets use only the
# no_std cross corpus in verification/ct-cross/src/lib.rs, because the std
# harness cannot be linked for them (no cross linker, bare-metal targets).
#
# This script only produces the material to review; it does not decide anything.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root"

out="target/ct-disasm"
rm -rf "$out"
mkdir -p "$out"

patterns='pqcore_ct::|pqcore_math::|pqcore_mlkem::|pqcore_mldsa::|pqcore_hash::|pqcore_secret::|pqcore_mlkem_simd::|pqcore_mldsa_simd::|pqcore_slhdsa::|pqcore_slhdsa_simd::|pqcore_hqc::|pqcore_hqc_simd::|pqcore_fndsa::|pqcore_fndsa_simd::|pqcore_lms::|pqcore_xmss::|pqcore_keccak_simd::|pqcore_cross_'

filter() {
    awk -v patterns="$patterns" '
        /^[0-9a-f]+ <.*>:$/ { keep = ($0 ~ patterns) }
        keep { print }
    '
}

llvm_objdump="$(command -v llvm-objdump-18 || command -v llvm-objdump || true)"
if [[ -z "$llvm_objdump" ]]; then
    echo "ct disassembly: llvm-objdump is required for cross-target review" >&2
    exit 1
fi

export RUSTFLAGS="-C relocation-model=static -C link-arg=-no-pie"
cargo build --release --manifest-path verification/ct/Cargo.toml \
    --locked --offline --bin pqcore-ct-harness
objdump -d --demangle verification/ct/target/release/pqcore-ct-harness \
    | filter > "$out/x86_64-unknown-linux-gnu.txt"

# The std harness does not link every algorithm crate; the cross corpus does.
# Build it for the host too and append, so x86_64 covers the same crate set as
# the cross targets.
cargo build --manifest-path verification/ct-cross/Cargo.toml --lib --release \
    --target x86_64-unknown-linux-gnu --locked --offline
rlibs=()
while IFS= read -r rlib; do
    rlibs+=("$rlib")
done < <(find verification/ct-cross/target/x86_64-unknown-linux-gnu/release -name 'libpqcore_*.rlib' | sort)
"$llvm_objdump" -d --demangle "${rlibs[@]}" | filter >> "$out/x86_64-unknown-linux-gnu.txt"

for target in aarch64-unknown-linux-gnu thumbv7em-none-eabihf riscv32imac-unknown-none-elf; do
    # Remove stale artifacts so the review covers only the current build.
    rm -rf "verification/ct-cross/target/$target"
    cargo build --manifest-path verification/ct-cross/Cargo.toml --lib --release \
        --target "$target" --locked --offline
    rlibs=()
    while IFS= read -r rlib; do
        rlibs+=("$rlib")
    done < <(find verification/ct-cross/target/"$target"/release -name 'libpqcore_*.rlib' | sort)
    "$llvm_objdump" -d --demangle "${rlibs[@]}" | filter > "$out/$target.txt"
done

for file in "$out"/*.txt; do
    functions="$(grep -c -E '^[0-9a-f]+ <.*>:$' "$file" || true)"
    lines="$(wc -l < "$file")"
    printf '%s: %s functions, %s lines\n' "$(basename "$file")" "$functions" "$lines"
done

echo "ct disassembly written to $out"
echo "review it against docs/CT_REVIEW.md; this script does not decide anything"
