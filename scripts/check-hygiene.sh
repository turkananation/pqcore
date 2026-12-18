#!/usr/bin/env bash
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root"

status=0

matches="$(grep -rnE '\.unwrap(_unchecked)?\(|\.expect\(|\b(panic|todo|unimplemented|unreachable)!' \
    crates --include='*.rs' || true)"
code_matches="$(printf '%s\n' "$matches" | grep -vE '^[^:]+:[0-9]+:[[:space:]]*//' || true)"
if [[ -n "$code_matches" ]]; then
    echo "panicking construct found in source:" >&2
    printf '%s\n' "$code_matches" >&2
    status=1
fi

allows="$(grep -rnE '#!?\[allow\(' crates --include='*.rs' || true)"
code_allows="$(printf '%s\n' "$allows" | grep -vE '^[^:]+:[0-9]+:[[:space:]]*//' || true)"
if [[ -n "$code_allows" ]]; then
    echo "lint suppressions are not permitted; fix the finding instead:" >&2
    printf '%s\n' "$code_allows" >&2
    status=1
fi

if [[ "$status" -eq 0 ]]; then
    echo "hygiene check: passed (no unwrap/expect/panic/todo/unimplemented/unreachable, no lint suppression)"
fi
exit "$status"
