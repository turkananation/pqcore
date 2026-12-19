#!/usr/bin/env sh
# Local, read-only GitHub MCP server wrapper.
#
# The token is never written to configuration or logs. It is taken from
# GITHUB_MCP_TOKEN, then GITHUB_PERSONAL_ACCESS_TOKEN, then an existing
# `gh auth token` login. Only the security-relevant read-only toolsets are
# exposed, and the server itself is started with --read-only.
set -eu

version="2.4.1"
data_dir="${PQCORE_MCP_DATA_DIR:-${XDG_DATA_HOME:-$HOME/.local/share}/pqcore/mcp}"
binary="$data_dir/github-mcp-server-v$version/github-mcp-server"

if [ ! -x "$binary" ]; then
    echo "github-mcp-server v$version is not installed; run scripts/install-mcp-tools.sh" >&2
    exit 127
fi

if [ -n "${GITHUB_MCP_TOKEN:-}" ]; then
    token="$GITHUB_MCP_TOKEN"
elif [ -n "${GITHUB_PERSONAL_ACCESS_TOKEN:-}" ]; then
    token="$GITHUB_PERSONAL_ACCESS_TOKEN"
elif command -v gh >/dev/null 2>&1; then
    token="$(gh auth token 2>/dev/null || true)"
else
    token=""
fi

if [ -z "$token" ]; then
    echo "No GitHub token available. Set GITHUB_MCP_TOKEN (preferred, fine-grained, read-only) or run 'gh auth login'." >&2
    exit 1
fi

GITHUB_PERSONAL_ACCESS_TOKEN="$token"
export GITHUB_PERSONAL_ACCESS_TOKEN

exec "$binary" stdio \
    --read-only \
    --lockdown-mode \
    --toolsets code_security,dependabot,secret_protection,security_advisories,actions \
    "$@"
