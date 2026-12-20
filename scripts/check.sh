#!/usr/bin/env bash
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root"

# The full local gate is the CI-equivalent script, which is also the pre-push
# hook target. See scripts/check-fast.sh for the quick pre-commit loop.
exec "$root/scripts/check-ci-local.sh" "$@"
