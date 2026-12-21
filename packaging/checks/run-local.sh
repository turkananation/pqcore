#!/usr/bin/env bash
# Runs every platform check that can execute in this environment.
#
#   packaging/checks/run-local.sh
#   PQCORE_SKIP_REPRODUCIBLE=1 packaging/checks/run-local.sh
#
# Foreign targets are compile-checked by check-cross-targets.sh; nothing here
# claims a Windows, Apple, Android, or big-endian execution.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$root"

run() {
    echo
    echo "==> $*"
    "$@"
}

run scripts/check-headers.sh
run scripts/check-ffi-smoke.sh
run packaging/checks/check-ffi-abi.sh
run packaging/checks/check-artifact-names.sh
run packaging/checks/check-cross-targets.sh

run cargo test -p pqcore-ffi -p pqcore-platform-wasm -p pqcore-platform-baremetal \
    -p pqcore-entropy -p pqcore-platform-std --locked
run cargo test -p pqcore-ffi --target x86_64-unknown-linux-musl --locked

run packaging/linux/verify-install.sh
run packaging/wasm/build.sh
run packaging/baremetal/build.sh

if [[ "${PQCORE_SKIP_REPRODUCIBLE:-0}" != "1" ]]; then
    run scripts/check-reproducible.sh
    run packaging/reproducible-build.sh
fi

echo
echo "run-local: all platform checks passed"
