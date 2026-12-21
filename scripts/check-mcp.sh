#!/usr/bin/env bash
# Offline MCP configuration smoke check for developer onboarding.
#
# Validates the project-local opencode.json and the GitHub wrapper without
# starting an MCP server, reading a token, contacting the network, or writing
# files. This is developer tooling evidence only: it is not a security audit,
# certification, or FIPS 140-3 validation claim.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root"

config="opencode.json"
failures=0

fail() {
    echo "mcp check: FAIL: $*" >&2
    failures=$((failures + 1))
}

if ! command -v jq >/dev/null 2>&1; then
    echo "mcp check: jq is required" >&2
    exit 1
fi

if ! jq -e . "$config" >/dev/null 2>&1; then
    echo "mcp check: $config is not valid JSON" >&2
    exit 1
fi

# Exactly the reviewed servers, and each one is a local stdio command.
configured="$(jq -r '.mcp.servers | keys | sort | join(",")' "$config")"
expected="github,rust-analyzer,semgrep"
if [[ "$configured" != "$expected" ]]; then
    fail "servers are '$configured' (expected '$expected')"
fi

# No remote transport anywhere: optional remote servers must be added
# deliberately, never enabled by the default configuration.
remote_count="$(jq '[.. | objects | select(.type? == "remote" or has("url"))] | length' "$config")"
if [[ "$remote_count" != "0" ]]; then
    fail "$remote_count remote MCP server entries found (remote servers must stay opt-in)"
fi

while IFS= read -r name; do
    if ! jq -e --arg name "$name" \
        '.mcp.servers[$name] | .type == "local" and (.command | type == "array" and length > 0)' \
        "$config" >/dev/null; then
        fail "server '$name' is not a local stdio command"
    fi
done < <(jq -r '.mcp.servers | keys[]' "$config")

# Semgrep: pinned, offline, with cloud/network features disabled.
if ! jq -e '.mcp.servers.semgrep.command |
    (index("--offline") != null) and
    (index("semgrep==1.190.0") != null) and
    (index("SEMGREP_APP_TOKEN") != null) and
    (index("SEMGREP_ACCESS_TOKEN") != null)' "$config" >/dev/null; then
    fail "semgrep is not pinned/offline or does not clear cloud tokens"
fi
if ! jq -e '.mcp.servers.semgrep.environment as $e |
    $e.SEMGREP_SEND_METRICS == "off" and
    $e.SEMGREP_ENABLE_VERSION_CHECK == "0" and
    $e.SEMGREP_FINDINGS_DISABLED == "true" and
    $e.SEMGREP_RULE_SCHEMA_DISABLED == "true" and
    $e.SEMGREP_SCAN_REMOTE_DISABLED == "true" and
    $e.SEMGREP_SCAN_SUPPLY_CHAIN_DISABLED == "true"' "$config" >/dev/null; then
    fail "semgrep network/metrics environment guardrails are incomplete"
fi

# GitHub: read-only local wrapper with the reviewed toolset allowlist.
github_command="$(jq -c '.mcp.servers.github.command' "$config")"
if [[ "$github_command" != '["sh","./scripts/mcp-github.sh"]' ]]; then
    fail "github command is $github_command (expected the local read-only wrapper)"
fi
for flag in --read-only --lockdown-mode; do
    if ! grep -q -- "$flag" scripts/mcp-github.sh; then
        fail "scripts/mcp-github.sh is missing $flag"
    fi
done
if ! grep -q 'toolsets code_security,dependabot,secret_protection,security_advisories,actions' \
    scripts/mcp-github.sh; then
    fail "scripts/mcp-github.sh toolsets changed from the reviewed read-only set"
fi
if grep -Eq '(echo|printf)[^#]*\$\{?token' scripts/mcp-github.sh; then
    fail "scripts/mcp-github.sh may print the GitHub token"
fi

# Deny rules for cloud and write tools (defense in depth behind the wrappers).
for action in \
    semgrep_semgrep_findings \
    semgrep_semgrep_rule_schema \
    semgrep_semgrep_scan_supply_chain \
    semgrep_semgrep_scan_remote \
    semgrep_semgrep_whoami \
    'github_create_*' \
    'github_update_*' \
    'github_delete_*' \
    'github_merge_*'; do
    if ! jq -e --arg action "$action" \
        '[.permissions[]? | select(.action == $action and .effect == "deny")] | length > 0' \
        "$config" >/dev/null; then
        fail "missing deny rule for $action"
    fi
done

# No secret material: only reviewed non-secret environment keys, and no
# token-shaped strings or credential-looking assignments in the config.
allowed_env="RUST_LOG SEMGREP_SEND_METRICS SEMGREP_ENABLE_VERSION_CHECK SEMGREP_FINDINGS_DISABLED SEMGREP_RULE_SCHEMA_DISABLED SEMGREP_SCAN_REMOTE_DISABLED SEMGREP_SCAN_SUPPLY_CHAIN_DISABLED"
unexpected_env="$(jq -r --arg allowed "$allowed_env" \
    '[.mcp.servers[].environment // {} | keys[]] | unique - ($allowed | split(" ")) | .[]' \
    "$config")"
if [[ -n "$unexpected_env" ]]; then
    fail "unexpected MCP environment keys: $(echo "$unexpected_env" | tr '\n' ' ')"
fi
if jq -r '.. | strings' "$config" |
    grep -Eq '(gh[pousr]_[A-Za-z0-9]{20,}|github_pat_|-----BEGIN [A-Z ]*PRIVATE KEY|AKIA[0-9A-Z]{16})'; then
    fail "a token-looking string is present in $config"
fi
if grep -Eqi '(token|secret|password|api[_-]?key)[[:space:]]*[:=][[:space:]]*"[^"]+"' "$config"; then
    fail "a credential-looking key/value is present in $config"
fi

if [[ "$failures" -ne 0 ]]; then
    echo "mcp check: failed ($failures problem(s))" >&2
    exit 1
fi
echo "mcp check: passed (3 local stdio servers; no remote servers, token material, network calls, or writes)"
