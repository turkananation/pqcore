# Development MCP setup

This repository uses a small, project-local MCP configuration for current Rust
and security context. MCP servers are developer tooling only. They are outside
the `pqcore-module` cryptographic boundary, are not shipped in the module,
and are not part of any FIPS 140-3 evidence claim.

The source of truth is `opencode.json` at the repository root. It contains no
secrets and is safe to commit.

## Configured servers

| Server | Version | Transport | Purpose | Guardrails |
| --- | --- | --- | --- | --- |
| `rust-analyzer` | `rust-analyzer-mcp` `0.4.0` + `rust-analyzer` for Rust `1.100.0` | Local stdio | Hover, definitions, references, symbols, diagnostics, completion, returned formatting/rename edits | LSP-only tools; no arbitrary shell command tool; `RUST_LOG=warn`; clippy checking configuration |
| `semgrep` | `semgrep` `1.190.0` via `uvx --offline` | Local stdio | Local static analysis, custom-rule scans, AST context | Metrics and version checks off; `SEMGREP_APP_TOKEN`/`SEMGREP_ACCESS_TOKEN` removed from child environment; cloud findings, remote scan, rule-schema fetch, and supply-chain daemon tools disabled by environment and permission rules |
| `github` | `github-mcp-server` `2.4.1` (checksum-verified official binary) | Local stdio | Read-only security alerts and CI context for the repository | `--read-only --lockdown-mode`; toolsets limited to `code_security,dependabot,secret_protection,security_advisories,actions`; token read from `GITHUB_MCP_TOKEN`, `GITHUB_PERSONAL_ACCESS_TOKEN`, or an existing `gh` session; never written to config or logs |

Only these three servers are enabled by default. Remote third-party servers are
not required for these checks; add one only after reviewing its data egress and
trust model.

## Install and verify

Prerequisites: Rust `1.100.0` toolchain via `rustup`, `cargo`, `uv`/`uvx`,
`curl`, `sha256sum`, `tar`, and for the convenient token fallback an
authenticated `gh` CLI. Python is not required by the servers.

Onboarding smoke check (offline, requires `jq`):

```sh
scripts/check-mcp.sh
# mcp check: passed (3 local stdio servers; no remote servers, token material, network calls, or writes)
```

It parses `opencode.json`, asserts that exactly the three reviewed local stdio
servers are configured and that no remote server entry exists, checks the
Semgrep offline/network-disabled environment and the GitHub read-only wrapper
flags, checks the deny rules, and rejects token-looking values or unexpected
environment keys. It never reads a token, starts a server, or touches the
network. Run it after changing `opencode.json`.

Live connection check (after installing the tools and providing a token):

```sh
scripts/install-mcp-tools.sh
opencode mcp list
```

Expected status:

```text
✓ github            connected
✓ opencode_console  connected   # supplied by the OpenCode environment, if present
✓ rust-analyzer     connected
✓ semgrep           connected
```

The installer pins:

- `rust-analyzer` to the toolchain in `rust-toolchain.toml`;
- `rust-analyzer-mcp` to `0.4.0` with `--locked`;
- Semgrep to `1.190.0`, pre-cached so the MCP command can run offline;
- the official GitHub MCP server release `v2.4.1` tarball, verified against the
  release SHA-256 before installation into
  `${XDG_DATA_HOME:-$HOME/.local/share}/pqcore/mcp/`.

For the GitHub server, use a fine-grained personal access token scoped to the
single PQCore repository with read-only permissions and a short expiration:

| Permission | Access | Used for |
| --- | --- | --- |
| Contents | Read | Repository and workflow context |
| Actions | Read | CI context |
| Code scanning alerts | Read | `code_security` tools |
| Dependabot alerts | Read | `dependabot` tools |
| Secret scanning alerts | Read | `secret_protection` tools |
| Repository security advisories | Read | `security_advisories` tools |

Grant nothing else: no write access on any resource, and no organization
administration, packages, workflows, or members permission. Do not use a
classic token with broad `repo`/`security_events` scopes; if one is
unavoidable, treat it as a higher-risk fallback, use it only for local
development, and rotate it. Keep the token in a file only the developer can
read (`chmod 600`) and load it from the environment rather than pasting it into
a prompt:

```sh
export GITHUB_MCP_TOKEN="$(cat ~/.config/pqcore/github-mcp-token)"
```

The token is a bearer credential; do not put it in `opencode.json`, shell
history, logs, or test fixtures, and prefer setting it once per session (or
through a secret manager) over a shell startup file. `scripts/mcp-github.sh`
falls back to `gh auth token` only so local development works without
duplicating a token; that fallback inherits whatever scopes the `gh` login has,
so shared or higher-assurance environments should set the explicit
fine-grained token instead. Revoke or rotate the token when access changes or
the machine is retired.

## Semgrep rules

Semgrep runs with metrics disabled, which means `semgrep_scan` must be given a
local config instead of `auto`/registry configs. Pass the repository-local
ruleset:

```json
{"config": ".semgrep/pqcore.yml"}
```

`.semgrep/pqcore.yml` currently checks non-boundary Rust sources for `unsafe`,
production `unwrap`/`expect`, and committed private-key material. It is a
supplement, not a replacement for `scripts/check-hygiene.sh`,
`scripts/check-unsafe.sh`, Clippy, or dependency gates. Every finding requires
human review.

## Permission rules and trust boundaries

`opencode.json` denies the Semgrep cloud/network tools by name even though
they are already removed from the tool list. It also denies obvious GitHub
write-tool prefixes as defense in depth behind `--read-only`.

MCP servers run with the developer's OS permissions. A compromised or
prompt-injected MCP server is still a developer-machine risk; this setup
reduces the exposed surface but does not sandbox processes. Keep secrets out
of prompts and untracked files, review tool calls, and do not add a server
with shell execution or repository write access without a separate review.

## Verification evidence (local, non-claim)

Verified on the development host:

- `scripts/check-mcp.sh` passes: exactly three local stdio servers are
  configured, with no remote server entries, token material, network calls, or
  writes.
- `opencode mcp list` reports all configured servers connected.
- A manual stdio MCP handshake returns rust-analyzer's 11 read-only LSP tools,
  Semgrep's 4 local tools (cloud tools absent), and GitHub's 13 read-only
  security/CI tools.
- A real `rust_analyzer_symbols` call returned symbols from
  `crates/core/pqcore-types/src/lib.rs`.
- `semgrep scan --config .semgrep/pqcore.yml --metrics=off` succeeds offline on
  the repository with zero findings and zero errors.

These checks demonstrate local tooling availability only; they are not a
security audit, certification, or FIPS validation.
