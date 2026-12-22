#!/usr/bin/env bash
# Production-source hygiene. Test, bench and example directories and
# #[cfg(test)] items are excluded; see scripts/check-hygiene.py for the exact
# rules (no panicking constructs; only reviewed Clippy suppressions).
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
exec python3 "$root/scripts/check-hygiene.py"
