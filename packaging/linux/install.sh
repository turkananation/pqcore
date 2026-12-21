#!/usr/bin/env bash
# Installs the Linux C ABI artifacts into a prefix using the layout documented
# for native platform integration.
#
#   PREFIX=/usr/local DESTDIR=/tmp/stage packaging/linux/install.sh
#
# The shared library is installed as libpqcore_ffi.so.1.0.0 with the
# libpqcore_ffi.so.1 and libpqcore_ffi.so symlinks; the static archive and the
# generated header are installed beside it.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$root"

prefix="${PREFIX:-/usr/local}"
destdir="${DESTDIR:-}"
libdir="${LIBDIR:-$prefix/lib}"
includedir="${INCLUDEDIR:-$prefix/include}"
system_libs="${SYSTEM_LIBS:--lpthread -ldl -lm}"

cargo build -p pqcore-ffi --release --locked

target_dir="${CARGO_TARGET_DIR:-$root/target}/release"
static="$target_dir/libpqcore_ffi.a"
shared="$target_dir/libpqcore_ffi.so"

for file in "$static" "$shared"; do
    [[ -f "$file" ]] || {
        echo "install: missing $file" >&2
        exit 1
    }
done

version="$(cargo pkgid -p pqcore-ffi | sed 's/.*[#@]//')"
abi="$(sed -n 's/^#define PQCORE_ABI_VERSION \([0-9][0-9]*\)$/\1/p' include/pqcore.h)"
[[ -n "$abi" ]] || {
    echo "install: cannot read PQCORE_ABI_VERSION from include/pqcore.h" >&2
    exit 1
}

real="libpqcore_ffi.so.$abi.0.0"
soname="libpqcore_ffi.so.$abi"

stage="$destdir$libdir"
docdir="$destdir$prefix/share/doc/pqcore"

install -d "$stage" "$destdir$includedir" "$stage/pkgconfig" \
    "$stage/cmake/pqcore" "$docdir/sbom"

install -m 0644 include/pqcore.h "$destdir$includedir/pqcore.h"
install -m 0644 "$static" "$stage/libpqcore_ffi.a"
install -m 0755 "$shared" "$stage/$real"
ln -sfn "$real" "$stage/$soname"
ln -sfn "$soname" "$stage/libpqcore_ffi.so"

sed \
    -e "s|@PREFIX@|$prefix|g" \
    -e "s|@VERSION@|$version|g" \
    -e "s|@LIBS_PRIVATE@|$system_libs|g" \
    packaging/pkgconfig/pqcore.pc.in >"$stage/pkgconfig/pqcore.pc"

sed \
    -e "s|@PREFIX@|$prefix|g" \
    -e "s|@VERSION@|$version|g" \
    -e "s|@ABI_VERSION@|$abi|g" \
    -e "s|@SHARED_LIBRARY@|$libdir/$real|g" \
    -e "s|@STATIC_LIBRARY@|$libdir/libpqcore_ffi.a|g" \
    -e "s|@SYSTEM_LIBRARIES@|$(printf '%s' "$system_libs" | sed 's/-l//g; s/ /;/g')|g" \
    packaging/cmake/pqcoreConfig.cmake.in >"$stage/cmake/pqcore/pqcoreConfig.cmake"

sed -e "s|@VERSION@|$version|g" \
    packaging/cmake/pqcoreConfigVersion.cmake.in \
    >"$stage/cmake/pqcore/pqcoreConfigVersion.cmake"

install -m 0644 LICENSE "$docdir/LICENSE"
install -m 0644 README.md "$docdir/README.md"
install -m 0644 sbom/pqcore.spdx "$docdir/sbom/pqcore.spdx"

echo "install: pqcore $version (ABI $abi) staged under ${destdir}${prefix}"
