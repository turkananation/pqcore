#!/usr/bin/env bash
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root"

cbindgen --config cbindgen.toml --crate pqcore-ffi --output include/pqcore.h 2>/dev/null
cc -std=c11 -Wall -Wextra -Werror -fsyntax-only -Iinclude tests/ffi_header_smoke.c

echo "headers generated: include/pqcore.h"
