#!/usr/bin/env bash
# Installs the optional hardware-enablement tools that are not in apt.
#
# Components:
#   asic   OpenROAD (OpenROAD-flow-scripts) + OpenLane 2 in a Python venv
#   pdk    SKY130 PDK through volare
#   ecp5   Project Trellis (ecppack/ecppll for ECP5 bitstreams)
#   gowin  Ap Y Cu La (Gowin chip database for nextpnr-gowin)
#
# Usage:
#   packaging/toolchains/install.sh [asic|pdk|ecp5|gowin|all] [--prefix DIR] [--dry-run]
#   packaging/toolchains/install.sh --apt-deps [asic|pdk|ecp5|gowin|all]
#
# The script never runs sudo. When apt packages are missing it prints the exact
# command and stops (unless --dry-run or --skip-apt-check). Source builds are
# long; --dry-run shows every command first.
#
# Version selection is deliberate but overridable:
#   OPENROAD_FLOW_SCRIPTS_TAG, OPENLANE_PIP_SPEC, VOLARE_PIP_SPEC,
#   SKY130_PDK_VERSION, PRJTRELLIS_TAG, APYCULA_PIP_SPEC.
#
# Nothing here is a hardware, timing, tapeout or certification claim.

set -euo pipefail

component="all"
prefix="${TOOLCHAIN_PREFIX:-$HOME/.local/pq-toolchain}"
dry_run=0
apt_deps_only=0
skip_apt_check=0

OPENROAD_FLOW_SCRIPTS_REPO="${OPENROAD_FLOW_SCRIPTS_REPO:-https://github.com/The-OpenROAD-Project/OpenROAD-flow-scripts.git}"
OPENROAD_FLOW_SCRIPTS_TAG="${OPENROAD_FLOW_SCRIPTS_TAG:-}"
OPENLANE_PIP_SPEC="${OPENLANE_PIP_SPEC:-openlane}"
VOLARE_PIP_SPEC="${VOLARE_PIP_SPEC:-volare}"
APYCULA_PIP_SPEC="${APYCULA_PIP_SPEC:-apycula}"
SKY130_PDK_VERSION="${SKY130_PDK_VERSION:-c6d73a35f524070e85faff4a6a9eef49553ebc2b}"
PRJTRELLIS_REPO="${PRJTRELLIS_REPO:-https://github.com/YosysHQ/prjtrellis.git}"
PRJTRELLIS_TAG="${PRJTRELLIS_TAG:-}"

usage() {
    cat <<'EOF'
Installs the optional hardware-enablement tools that are not in apt.

Usage:
  packaging/toolchains/install.sh [asic|pdk|ecp5|gowin|all] [--prefix DIR] [--dry-run]
  packaging/toolchains/install.sh --apt-deps [asic|pdk|ecp5|gowin|all]

Components:
  asic   OpenROAD (OpenROAD-flow-scripts) + OpenLane 2 (Python venv)
  pdk    SKY130 PDK (volare)
  ecp5   Project Trellis (ECP5 bitstream tools)
  gowin  Ap Y Cu La (Gowin chip database)

Options:
  --prefix DIR      install prefix (default: $HOME/.local/pq-toolchain)
  --dry-run         print every command without executing it
  --apt-deps        only print the apt package list for the component
  --skip-apt-check  do not stop when apt packages are missing

Environment overrides: OPENROAD_FLOW_SCRIPTS_TAG, OPENLANE_PIP_SPEC,
VOLARE_PIP_SPEC, SKY130_PDK_VERSION, PRJTRELLIS_TAG, APYCULA_PIP_SPEC.
EOF
}

die() {
    printf 'toolchain-install: %s\n' "$*" >&2
    exit 1
}

run() {
    if ((dry_run)); then
        printf '+'
        printf ' %q' "$@"
        printf '\n'
    else
        "$@"
    fi
}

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

require() {
    if ((dry_run)); then
        return 0
    fi
    command -v "$1" >/dev/null 2>&1 || die "missing required tool: $1"
}

apt_packages() {
    case "$1" in
        asic)
            cat <<'EOF'
build-essential cmake git ninja-build python3 python3-venv python3-pip \
swig libboost-all-dev libeigen3-dev tcl-dev tcl bison flex \
libreadline-dev pkg-config tcl-tclreadline libspdlog-dev libfmt-dev \
libhiredis-dev zlib1g-dev libzstd-dev libedit-dev libomp-dev lcov valgrind \
magic netgen klayout yosys verilator
EOF
            ;;
        pdk)
            echo "python3 python3-venv python3-pip git"
            ;;
        ecp5)
            echo "build-essential cmake git python3 libboost-all-dev"
            ;;
        gowin)
            echo "python3 python3-venv python3-pip"
            ;;
        all)
            {
                apt_packages asic
                apt_packages pdk
                apt_packages ecp5
                apt_packages gowin
            } | tr '\\\n' '  ' | xargs -n1 | sort -u | xargs
            ;;
        *)
            die "unknown component: $1"
            ;;
    esac
}

print_apt_command() {
    local packages
    packages="$(apt_packages "$1" | tr '\\\n' '  ')"
    printf 'toolchain-install: install the apt prerequisites first:\n'
    printf '  sudo apt-get update && sudo apt-get install -y %s\n' "$packages"
}

apt_missing() {
    local package
    local missing=()
    # apt_packages returns a line with backslash continuations; collapse them.
    for package in $(apt_packages "$1" | tr '\\\n' '  '); do
        if ! dpkg -s "$package" >/dev/null 2>&1; then
            missing+=("$package")
        fi
    done
    if ((${#missing[@]})); then
        printf 'toolchain-install: missing apt packages: %s\n' "${missing[*]}" >&2
        print_apt_command "$1" >&2
        if ((dry_run || skip_apt_check)); then
            return 0
        fi
        exit 1
    fi
}

install_pdk() {
    apt_missing pdk
    local venv="$prefix/pdk-venv"
    if [[ ! -x "$venv/bin/volare" ]]; then
        run python3 -m venv "$venv"
        run "$venv/bin/pip" install --upgrade pip
        run "$venv/bin/pip" install "$VOLARE_PIP_SPEC"
    fi
    # An explicit version is required: without one volare tries to read
    # OpenLane's tool_metadata.yml from the current directory and fails.
    run "$venv/bin/volare" enable --pdk sky130 "$SKY130_PDK_VERSION"
    printf 'toolchain-install: export PDK_ROOT=%q and PDK=%q\n' \
        "$HOME/.volare" "sky130A"
}

install_ecp5() {
    apt_missing ecp5
    require git
    require cmake
    local source="$prefix/src/prjtrellis"
    local target="$prefix/ecp5"
    if [[ ! -d "$source/.git" ]]; then
        run git clone --depth 1 "$PRJTRELLIS_REPO" "$source"
    fi
    if [[ -n "$PRJTRELLIS_TAG" ]]; then
        run git -C "$source" fetch --depth 1 origin "$PRJTRELLIS_TAG"
        run git -C "$source" checkout --detach FETCH_HEAD
    fi
    run cmake -S "$source" -B "$source/build" -G Ninja \
        -DCMAKE_BUILD_TYPE=Release \
        -DCMAKE_INSTALL_PREFIX="$target"
    run cmake --build "$source/build" --parallel
    run cmake --install "$source/build"
    printf 'toolchain-install: export PATH=%q:$PATH\n' "$target/bin"
}

install_gowin() {
    apt_missing gowin
    local venv="$prefix/gowin-venv"
    if [[ ! -x "$venv/bin/pip" ]]; then
        run python3 -m venv "$venv"
        run "$venv/bin/pip" install --upgrade pip
        run "$venv/bin/pip" install "$APYCULA_PIP_SPEC"
    fi
    printf 'toolchain-install: apycula installed in %q (nextpnr-gowin reads its chipdb)\n' "$venv"
}

install_asic() {
    apt_missing asic
    require git
    require cmake
    local ofs="$prefix/src/OpenROAD-flow-scripts"
    local openlane_venv="$prefix/openlane-venv"
    if [[ ! -d "$ofs/.git" ]]; then
        run git clone "$OPENROAD_FLOW_SCRIPTS_REPO" "$ofs"
    fi
    if [[ -n "$OPENROAD_FLOW_SCRIPTS_TAG" ]]; then
        run git -C "$ofs" fetch --tags origin "$OPENROAD_FLOW_SCRIPTS_TAG"
        run git -C "$ofs" checkout --detach FETCH_HEAD
    fi
    # The upstream setup script is the supported entry point; it builds or
    # downloads the OpenROAD tool binaries depending on the checkout.
    run_in "$ofs" ./setup.sh
    if [[ ! -x "$openlane_venv/bin/openlane" ]]; then
        run python3 -m venv "$openlane_venv"
        run "$openlane_venv/bin/pip" install --upgrade pip
        run "$openlane_venv/bin/pip" install "$OPENLANE_PIP_SPEC"
    fi
    printf 'toolchain-install: source %q/env.sh (OpenROAD) and activate %q\n' \
        "$ofs" "$openlane_venv"
}

while (($#)); do
    case "$1" in
        asic|pdk|ecp5|gowin|all) component="$1" ;;
        --prefix)
            shift
            (($#)) || die "--prefix needs a directory"
            prefix="$1"
            ;;
        --prefix=*) prefix="${1#*=}" ;;
        --dry-run) dry_run=1 ;;
        --apt-deps) apt_deps_only=1 ;;
        --skip-apt-check) skip_apt_check=1 ;;
        -h|--help)
            usage
            exit 0
            ;;
        *) die "unknown argument: $1" ;;
    esac
    shift
done

if ((apt_deps_only)); then
    if [[ "$component" == "all" ]]; then
        apt_packages all
    else
        apt_packages "$component"
    fi
    exit 0
fi

prefix="$(realpath -m "$prefix")"
if ((!dry_run)); then
    mkdir -p "$prefix"
fi

case "$component" in
    asic) install_asic ;;
    pdk) install_pdk ;;
    ecp5) install_ecp5 ;;
    gowin) install_gowin ;;
    all)
        install_asic
        install_pdk
        install_ecp5
        install_gowin
        ;;
esac

if ((dry_run)); then
    printf 'toolchain-install: dry run complete (prefix %s)\n' "$prefix"
else
    printf 'toolchain-install: %s installed into %s\n' "$component" "$prefix"
fi
