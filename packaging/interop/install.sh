#!/usr/bin/env bash
# Builds the interop peers that are not current in the distro (OpenSSL 4.x,
# AWS-LC, BoringSSL, wolfSSL) from pinned upstream sources into a local prefix.
#
# Ubuntu ships OpenSSL 3.0.13 and wolfSSL 5.6.6, neither of which exposes the
# standardized ML-KEM/ML-DSA/SLH-DSA API. Nothing is installed system-wide:
# every peer gets its own prefix because the upstreams use the
# OpenSSL-compatible `libcrypto`/`libssl` names. The interop harness discovers
# a built peer through pkg-config (or PQCORE_OPENSSL for the CLI):
#
#   export PKG_CONFIG_PATH="$PWD/dist/interop/aws-lc/lib/pkgconfig:$PWD/dist/interop/boringssl/lib/pkgconfig"
#   export PQCORE_OPENSSL="$PWD/dist/interop/openssl/bin/openssl"
#
# Usage:
#   packaging/interop/install.sh [all|openssl|aws-lc|boringssl|wolfssl] [--prefix DIR] [--dry-run]
#   packaging/interop/install.sh --system-deps
#
# `--system-deps` prints the apt commands for the packaged peers and toolchain.
# `--dry-run` prints every command without executing it.
#
# Requirements: git, cmake, ninja (or make), a C/C++ toolchain, perl, and Go.
# OpenSSL uses perl+make; AWS-LC and BoringSSL generate source files with Go.
set -euo pipefail

OPENSSL_REPO="https://github.com/openssl/openssl.git"
# Pinned 2026-12-22: official tag openssl-4.1.1, peeled commit below.
OPENSSL_TAG="openssl-4.1.1"
OPENSSL_COMMIT="e6d19b7ea82019f3b12f1dc6c291e4d7bda36e39"
AWS_LC_REPO="https://github.com/aws/aws-lc.git"
AWS_LC_TAG="v5.19.0"
# Official GitHub mirror of boringssl.googlesource.com; the mirror is used
# because a shallow fetch of an arbitrary commit is more reliable there.
BORINGSSL_REPO="https://github.com/google/boringssl.git"
# Pinned on 2026-12-22 from the GitHub mirror HEAD; BoringSSL has no releases,
# so a commit is the pin.
BORINGSSL_COMMIT="44fd7610cb31e1be32736ed9028073f446cc6976"
WOLFSSL_REPO="https://github.com/wolfSSL/wolfssl.git"
WOLFSSL_TAG="v5.9.6-stable"
WOLFSSL_COMMIT="e45c9bb894c69176b7c1b8c45aa04fbe258a3370"

peer="all"
prefix=""
dry_run=0
print_system_deps=0

usage() {
    cat <<'EOF'
Builds pinned interop peers into a local prefix.

Usage:
  packaging/interop/install.sh [all|openssl|aws-lc|boringssl|wolfssl] [--prefix DIR] [--dry-run]
  packaging/interop/install.sh --system-deps

Pins:
  OpenSSL   openssl-4.1.1 (commit e6d19b7ea82019f3b12f1dc6c291e4d7bda36e39)
  AWS-LC    v5.19.0
  BoringSSL commit 44fd7610cb31e1be32736ed9028073f446cc6976

--system-deps prints the apt commands for the packaged peers and toolchain.
--dry-run prints every command without executing it.
EOF
}

die() {
    printf 'interop-install: %s\n' "$*" >&2
    exit 1
}

# Runs a command, or prints it in dry-run mode.
run() {
    if ((dry_run)); then
        printf '+'
        printf ' %q' "$@"
        printf '\n'
    else
        "$@"
    fi
}

# Runs a command in `directory`, or prints it in dry-run mode.
run_in() {
    local directory="$1"
    shift
    if ((dry_run)); then
        printf '+ (cd %q &&' "$directory"
        printf ' %q' "$@"
        printf ')\n'
    else
        (cd "$directory" && "$@")
    fi
}

# Requires a tool only when a real build is about to happen.
require() {
    if ((dry_run)); then
        return 0
    fi
    command -v "$1" >/dev/null 2>&1 || die "missing required tool: $1"
}

# Writes stdin to a file, or prints the destination in dry-run mode.
write_file() {
    local destination="$1"
    if ((dry_run)); then
        printf '+ write %s\n' "$destination"
        sed 's/^/    /'
    else
        mkdir -p "$(dirname "$destination")"
        cat >"$destination"
    fi
}

build_openssl() {
    local root="$prefix/openssl"
    local source="$prefix/src/openssl"
    local jobs
    jobs="$(getconf _NPROCESSORS_ONLN 2>/dev/null || echo 2)"
    require git
    require perl
    require make
    require cc
    if [[ ! -d "$source/.git" ]]; then
        run git clone --depth 1 --branch "$OPENSSL_TAG" "$OPENSSL_REPO" "$source"
    fi
    if ((!dry_run)); then
        local actual
        actual="$(git -C "$source" rev-parse HEAD)"
        [[ "$actual" == "$OPENSSL_COMMIT" ]] ||
            die "OpenSSL checkout is $actual, expected pinned $OPENSSL_COMMIT"
    fi
    run_in "$source" ./Configure \
        --prefix="$root" \
        --openssldir="$root/ssl" \
        no-shared no-tests no-docs
    run make -C "$source" -j"$jobs"
    run make -C "$source" install_sw
}

build_aws_lc() {
    local root="$prefix/aws-lc"
    local source="$prefix/src/aws-lc"
    local build="$prefix/build/aws-lc"
    require git
    require cmake
    require ninja
    require go
    require perl
    if [[ ! -d "$source/.git" ]]; then
        run git clone --depth 1 --branch "$AWS_LC_TAG" "$AWS_LC_REPO" "$source"
    fi
    run cmake -S "$source" -B "$build" -G Ninja \
        -DCMAKE_BUILD_TYPE=Release \
        -DCMAKE_INSTALL_PREFIX="$root" \
        -DBUILD_SHARED_LIBS=OFF \
        -DBUILD_TESTING=OFF
    run cmake --build "$build" --parallel
    run cmake --install "$build"
    write_file "$root/lib/pkgconfig/aws-lc.pc" <<EOF
prefix=$root
exec_prefix=\${prefix}
libdir=\${exec_prefix}/lib
includedir=\${prefix}/include

Name: aws-lc
Description: AWS-LC $AWS_LC_TAG (pinned; built by packaging/interop/install.sh)
Version: ${AWS_LC_TAG#v}
Libs: -L\${libdir} -lssl -lcrypto
Cflags: -I\${includedir}
EOF
}

build_boringssl() {
    local root="$prefix/boringssl"
    local source="$prefix/src/boringssl"
    local build="$prefix/build/boringssl"
    require git
    require cmake
    require ninja
    require go
    if [[ ! -d "$source/.git" ]]; then
        run git clone "$BORINGSSL_REPO" "$source"
    fi
    # The pinned commit is on the cloned history; checking it out directly
    # avoids relying on servers that refuse to serve arbitrary unadvertised
    # object ids for shallow fetches.
    run git -C "$source" checkout --detach "$BORINGSSL_COMMIT"
    run cmake -S "$source" -B "$build" -G Ninja \
        -DCMAKE_BUILD_TYPE=Release \
        -DCMAKE_POSITION_INDEPENDENT_CODE=ON
    run cmake --build "$build" --parallel
    run mkdir -p "$root/include" "$root/lib"
    run cp -R "$source/include/openssl" "$root/include/"
    if ((dry_run)); then
        printf '+ install libcrypto.a libssl.a from %s into %s/lib\n' "$build" "$root"
    else
        local name found
        for name in libcrypto.a libssl.a; do
            found="$(find "$build" -name "$name" -print -quit)"
            [[ -n "$found" ]] || die "BoringSSL build did not produce $name"
            install -m 0644 "$found" "$root/lib/$name"
        done
    fi
    write_file "$root/lib/pkgconfig/boringssl.pc" <<EOF
prefix=$root
exec_prefix=\${prefix}
libdir=\${exec_prefix}/lib
includedir=\${prefix}/include

Name: boringssl
Description: BoringSSL commit $BORINGSSL_COMMIT (pinned; built by packaging/interop/install.sh)
Version: 0.0.0
Libs: -L\${libdir} -lssl -lcrypto
Cflags: -I\${includedir}
EOF
}

build_wolfssl() {
    local root="$prefix/wolfssl"
    local source="$prefix/src/wolfssl"
    local build="$prefix/build/wolfssl"
    require git
    require cmake
    require ninja
    if [[ ! -d "$source/.git" ]]; then
        run git clone --depth 1 --branch "$WOLFSSL_TAG" "$WOLFSSL_REPO" "$source"
    fi
    if ((!dry_run)); then
        local actual
        actual="$(git -C "$source" rev-parse HEAD)"
        [[ "$actual" == "$WOLFSSL_COMMIT" ]] ||
            die "wolfSSL checkout is $actual, expected pinned $WOLFSSL_COMMIT"
    fi
    run cmake -S "$source" -B "$build" -G Ninja \
        -DCMAKE_BUILD_TYPE=Release \
        -DCMAKE_INSTALL_PREFIX="$root" \
        -DBUILD_SHARED_LIBS=OFF \
        -DWOLFSSL_MLKEM=yes \
        -DWOLFSSL_MLDSA=yes \
        -DWOLFSSL_SLHDSA=yes
    run cmake --build "$build" --parallel
    run cmake --install "$build"
}

system_deps() {
    cat <<'EOF'
# Packaged peers plus the source-build toolchain (Ubuntu):
sudo apt-get update && sudo apt-get install -y \
  build-essential pkg-config git cmake ninja-build golang-go perl \
  libssl-dev libwolfssl-dev

# Dart SDK from the official apt repository (only when the Dart peer is used):
wget -qO- https://dl-ssl.google.com/linux/linux_signing_key.pub | sudo gpg --dearmor -o /usr/share/keyrings/dart.gpg
echo 'deb [signed-by=/usr/share/keyrings/dart.gpg] https://storage.googleapis.com/download.dartlang.org/linux/debian stable main' | sudo tee /etc/apt/sources.list.d/dart_stable.list
sudo apt-get update && sudo apt-get install -y dart
EOF
}

while (($#)); do
    case "$1" in
        all|openssl|aws-lc|boringssl|wolfssl) peer="$1" ;;
        --prefix)
            shift
            (($#)) || die "--prefix needs a directory"
            prefix="$1"
            ;;
        --prefix=*) prefix="${1#*=}" ;;
        --dry-run) dry_run=1 ;;
        --system-deps) print_system_deps=1 ;;
        -h|--help)
            usage
            exit 0
            ;;
        *) die "unknown argument: $1" ;;
    esac
    shift
done

if ((print_system_deps)); then
    system_deps
    exit 0
fi

if [[ -z "$prefix" ]]; then
    prefix="${PREFIX:-$PWD/dist/interop}"
fi
prefix="$(realpath -m "$prefix")"
if ((!dry_run)); then
    mkdir -p "$prefix"
fi

case "$peer" in
    all)
        build_openssl
        build_aws_lc
        build_boringssl
        build_wolfssl
        ;;
    openssl) build_openssl ;;
    aws-lc) build_aws_lc ;;
    boringssl) build_boringssl ;;
    wolfssl) build_wolfssl ;;
esac

if ((dry_run)); then
    printf 'interop-install: dry run complete (prefix %s)\n' "$prefix"
else
    printf 'interop-install: built %s into %s\n' "$peer" "$prefix"
    printf 'interop-install: export PQCORE_OPENSSL="%s/openssl/bin/openssl"\n' "$prefix"
    printf 'interop-install: export PKG_CONFIG_PATH="%s/aws-lc/lib/pkgconfig:%s/boringssl/lib/pkgconfig:%s/wolfssl/lib/pkgconfig"\n' \
        "$prefix" "$prefix" "$prefix"
fi
