#!/usr/bin/env bash
# Builds both bare-metal firmware examples for their targets.
#
# Build evidence only: no board and no qemu is used. qemu is not configured here
# because the placeholder memory maps are not a qemu board layout.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"

build() {
    local dir="$1" elf="$2"
    echo "baremetal build: $dir"
    (cd "$root/$dir" && cargo build --release)
    [[ -f "$root/$dir/$elf" ]] || {
        echo "baremetal build: missing $elf" >&2
        exit 1
    }
    file "$root/$dir/$elf"
}

build packaging/baremetal/thumbv7em-firmware \
    target/thumbv7em-none-eabihf/release/pqcore-firmware-thumbv7em
build packaging/baremetal/riscv32imac-firmware \
    target/riscv32imac-unknown-none-elf/release/pqcore-firmware-riscv32imac

echo "baremetal build: passed (thumbv7em-none-eabihf and riscv32imac-unknown-none-elf ELF images)"
echo "baremetal build: execution requires a board or a qemu-matching linker script (unverified)"
