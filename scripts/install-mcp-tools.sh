#!/usr/bin/env bash
# Install the exact-pinned local MCP servers used by this repository.
# This is developer tooling only; it is outside the cryptographic boundary.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root"

rust_analyzer_mcp_version="0.4.0"
semgrep_version="1.190.0"
github_mcp_version="2.4.1"
toolchain="$(sed -n 's/^channel *= *"\(.*\)"/\1/p' rust-toolchain.toml)"
if [ -z "$toolchain" ]; then
    echo "could not read toolchain channel from rust-toolchain.toml" >&2
    exit 1
fi

echo "==> rust-analyzer component for toolchain $toolchain"
rustup component add rust-analyzer --toolchain "$toolchain"
rust-analyzer --version

echo "==> rust-analyzer-mcp $rust_analyzer_mcp_version"
if ! command -v rust-analyzer-mcp >/dev/null 2>&1 ||
    ! rust-analyzer-mcp --version 2>/dev/null | grep -Fq "$rust_analyzer_mcp_version"; then
    cargo install --locked rust-analyzer-mcp --version "$rust_analyzer_mcp_version"
fi
rust-analyzer-mcp --version

echo "==> semgrep $semgrep_version (cached via uvx)"
if ! command -v uvx >/dev/null 2>&1; then
    echo "uvx is required to run the pinned Semgrep MCP server" >&2
    exit 1
fi
uvx --from "semgrep==$semgrep_version" semgrep --version
if ! uvx --offline --from "semgrep==$semgrep_version" semgrep mcp --help >/dev/null 2>&1; then
    echo "pinned semgrep MCP cache check failed" >&2
    exit 1
fi

echo "==> github-mcp-server $github_mcp_version"
data_dir="${PQCORE_MCP_DATA_DIR:-${XDG_DATA_HOME:-$HOME/.local/share}/pqcore/mcp}"
target_dir="$data_dir/github-mcp-server-v$github_mcp_version"
target="$target_dir/github-mcp-server"

if [ ! -x "$target" ]; then
    os="$(uname -s)"
    arch="$(uname -m)"
    case "$os/$arch" in
        Linux/x86_64)
            asset="github-mcp-server_Linux_x86_64.tar.gz"
            sha256="0cfa5ad51b4351c33d4f8ffd81a7216a08dc30833af578d25d5df1bb8c662c17"
            ;;
        Linux/aarch64 | Linux/arm64)
            asset="github-mcp-server_Linux_arm64.tar.gz"
            sha256="dda9898e823dacf2da849406ca33387cf60636a2d93cff1dd85514620daa88dd"
            ;;
        Darwin/arm64)
            asset="github-mcp-server_Darwin_arm64.tar.gz"
            sha256="1828c3ceeca346ef8c27646b05266bb1a66748660b0c145203d38a7599812f70"
            ;;
        Darwin/x86_64)
            asset="github-mcp-server_Darwin_x86_64.tar.gz"
            sha256="228ddc256e4f5b7093e194a2926f1980801bc1dc1e87c2f6118b8eaed55335f8"
            ;;
        *)
            echo "unsupported platform for github-mcp-server: $os/$arch" >&2
            exit 1
            ;;
    esac

    url="https://github.com/github/github-mcp-server/releases/download/v$github_mcp_version/$asset"
    tmp="$(mktemp -d "${TMPDIR:-/tmp}/pqcore-github-mcp.XXXXXX")"
    trap 'rm -rf "$tmp"' EXIT
    curl -fsSL --proto '=https' --tlsv1.2 -o "$tmp/$asset" "$url"
    actual="$(sha256sum "$tmp/$asset" | awk '{print $1}')"
    if [ "$actual" != "$sha256" ]; then
        echo "checksum mismatch for $asset: expected $sha256, got $actual" >&2
        exit 1
    fi
    tar -xzf "$tmp/$asset" -C "$tmp"
    if [ ! -x "$tmp/github-mcp-server" ]; then
        echo "github-mcp-server binary missing from $asset" >&2
        exit 1
    fi
    mkdir -p "$target_dir"
    install -m 0755 "$tmp/github-mcp-server" "$target"
fi

echo "installed: $target"
echo "Run 'opencode mcp list' to verify connections."
