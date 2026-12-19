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

For the GitHub server, prefer a fine-grained personal access token with only
read access to the repository and security alerts:

```sh
export GITHUB_MCP_TOKEN="$(cat ~/.config/pqcore/github-mcp-token)"
```

The token is a bearer credential; do not put it in `opencode.json`, shell
history, logs, or test fixtures. `scripts/mcp-github.sh` falls back to
`gh auth token` only so local development works without duplicating a token.
For shared or higher-assurance environments, use the explicit fine-grained
token and rotate it when access changes.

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
