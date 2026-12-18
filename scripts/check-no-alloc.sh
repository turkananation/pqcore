#!/usr/bin/env bash
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root"

# Host-side and tool crates are explicitly allowlisted as std consumers. Every
# other crate is a core, algorithm, module, or embedded platform crate.
host_crates=("pqcore-ffi" "pqcore-ref" "pqcore-vectors" "pqcore-platform-std")

is_host_crate() {
    local name="$1"
    local host
    for host in "${host_crates[@]}"; do
        if [[ "$name" == "$host" ]]; then
            return 0
        fi
    done
    return 1
}

status=0

while IFS= read -r -d '' manifest; do
    crate_dir="$(dirname "$manifest")"
    crate_name="$(basename "$crate_dir")"
    lib="$crate_dir/src/lib.rs"
    if [[ ! -f "$lib" ]]; then
        echo "missing library root: $lib" >&2
        status=1
        continue
    fi
    if is_host_crate "$crate_name"; then
        continue
    fi
    if ! grep -q '^#!\[no_std\]' "$lib"; then
        echo "missing #![no_std]: $lib" >&2
        status=1
    fi
done < <(find crates -mindepth 2 -maxdepth 4 -name Cargo.toml -print0 | sort -z)

if grep -rnE 'extern crate alloc|(^|[^A-Za-z0-9_])alloc::|use[[:space:]]+alloc([;:[:space:]]|$)' \
    crates --include='*.rs'; then
    echo "explicit allocator usage is forbidden in PQCore crates" >&2
    status=1
fi

if [[ "$status" -eq 0 ]]; then
    echo "no-alloc check: passed (no_std core/algorithm/module crates, no explicit alloc usage)"
fi
exit "$status"
