#!/usr/bin/env bash
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root"

git rev-parse --git-dir >/dev/null 2>&1 \
    || { echo "git hooks: not inside a git checkout" >&2; exit 1; }

chmod +x .githooks/pre-commit .githooks/pre-push scripts/check-ci-local.sh
git config core.hooksPath .githooks

echo "git hooks installed: core.hooksPath=.githooks"
echo "  pre-commit: scripts/check-fast.sh"
echo "  pre-push:   scripts/check-ci-local.sh"
