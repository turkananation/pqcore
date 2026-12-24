#!/usr/bin/env bash
# Generate one XMSS/XMSS^MT oracle record from the pinned CC0 reference.
#
#   scripts/xmss-oracle-generate.sh <xmss|xmssmt> <oid-decimal> <out-file>
#
# Fetches (and caches) the pinned XMSS/xmss-reference archive, verifies its
# SHA-256, builds the harness in testdata/xmss/generator against it with -O3,
# runs the one parameter set, and writes the record atomically (temp file in
# the destination directory, then rename). Prints the elapsed seconds.
#
# The h'=20 sets take hours per record; this script does not impose a timeout,
# so the caller (CI or a human) decides. The cache location can be overridden
# with XMSS_REFERENCE_CACHE; it defaults to
# ${XDG_CACHE_HOME:-$HOME/.cache}/pqcore-xmss-reference.
#
# Requirements: bash, curl, tar, sha256sum, make, a C compiler, OpenSSL headers
# (libssl-dev on Debian/Ubuntu).

set -euo pipefail

REF_COMMIT=171ccbd26f098542a67eb5d2b128281c80bd71a6
REF_SHA256=a6c8db104d1bfb500d468faaca4d0426769bace4514da77ee411e2e8992e162d
REF_URL="https://github.com/XMSS/xmss-reference/archive/${REF_COMMIT}.tar.gz"

usage() {
    echo "usage: $0 <xmss|xmssmt> <oid-decimal> <out-file>" >&2
}

if [ "$#" -ne 3 ]; then
    usage
    exit 2
fi

kind=$1
oid=$2
out=$3

case "$kind" in
    xmss | xmssmt) ;;
    *)
        echo "error: kind must be 'xmss' or 'xmssmt', got '$kind'" >&2
        usage
        exit 2
        ;;
esac

if ! [[ $oid =~ ^[0-9]+$ ]]; then
    echo "error: OID must be decimal, got '$oid'" >&2
    usage
    exit 2
fi

root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
generator=$root/testdata/xmss/generator
cache=${XMSS_REFERENCE_CACHE:-${XDG_CACHE_HOME:-$HOME/.cache}/pqcore-xmss-reference}
tarball=$cache/xmss-reference-$REF_COMMIT.tar.gz
reference=$cache/xmss-reference-$REF_COMMIT

mkdir -p "$cache"
if [ ! -f "$tarball" ]; then
    echo "fetching $REF_URL" >&2
    partial=$(mktemp "$cache/.xmss-reference.XXXXXX")
    curl -fsSL --retry 3 -o "$partial" "$REF_URL"
    mv "$partial" "$tarball"
fi

actual=$(sha256sum "$tarball" | awk '{print $1}')
if [ "$actual" != "$REF_SHA256" ]; then
    echo "error: xmss-reference archive SHA-256 mismatch" >&2
    echo "  expected: $REF_SHA256" >&2
    echo "  actual:   $actual" >&2
    echo "  file:     $tarball" >&2
    echo "Delete the cached archive and retry." >&2
    exit 1
fi

if [ ! -d "$reference" ]; then
    extract=$(mktemp -d "$cache/.extract.XXXXXX")
    tar xzf "$tarball" -C "$extract"
    mv "$extract/xmss-reference-$REF_COMMIT" "$reference"
    rmdir "$extract"
fi

# Build outside the worktree so the source tree stays clean. The Makefile from
# testdata/xmss/generator is reused verbatim; -O3 is forced here.
build=$(mktemp -d "${TMPDIR:-/tmp}/xmss-oracle-build.XXXXXX")
tmp=
cleanup() {
    if [ -n "$tmp" ]; then
        rm -f "$tmp"
    fi
    rm -rf "$build"
}
trap cleanup EXIT

cp "$generator/Makefile" "$generator/oracle.c" "$build/"
make -C "$build" \
    XMSS_REFERENCE="$reference" \
    CC="${CC:-cc}" \
    CFLAGS="-O3 -Wall -Wextra -Wpedantic" \
    oracle

mkdir -p "$(dirname "$out")"
tmp=$(mktemp "$(dirname "$out")/.$(basename "$out").XXXXXX")

start=$SECONDS
"$build/oracle" "$kind" "$oid" >"$tmp"
elapsed=$((SECONDS - start))

IFS=' ' read -r got_kind got_oid got_index _ <"$tmp"
if [ "$got_kind" != "$kind" ] || [ "$got_oid" != "$oid" ] || [ "$got_index" != 3 ]; then
    echo "error: unexpected record header '$got_kind $got_oid $got_index'" >&2
    exit 1
fi

mv -f "$tmp" "$out"
tmp=
printf 'elapsed_seconds=%d\n' "$elapsed"
