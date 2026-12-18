#!/usr/bin/env bash
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root"

if ! command -v cbindgen >/dev/null 2>&1; then
    echo "header check: cbindgen is required" >&2
    exit 1
fi

expected="include/pqcore.h"
if [[ ! -f "$expected" ]]; then
    echo "header check: missing $expected" >&2
    exit 1
fi

tmp="$(mktemp)"
trap 'rm -f "$tmp"' EXIT

cbindgen --config cbindgen.toml --crate pqcore-ffi --output "$tmp" 2>/dev/null
diff -u "$expected" "$tmp"

cc -std=c11 -Wall -Wextra -Werror -fsyntax-only -Iinclude tests/ffi_header_smoke.c
printf '#include "pqcore.h"\nint main() { return PQCORE_OK; }\n' \
    | c++ -std=c++17 -Wall -Wextra -Werror -fsyntax-only -x c++ -Iinclude -

echo "header check: passed (cbindgen diff, C11 smoke, C++17 include)"
