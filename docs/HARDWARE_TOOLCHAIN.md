# Hardware toolchain: requirements, reasons and installation

Status: toolchain plan and installer. Host simulation and build-only flows
only. No FPGA board, ASIC PDK or silicon is present, and no timing, tapeout,
certification or compliance claim is made.

This document records every tool needed on the path

```text
golden model -> RTL simulation -> FPGA bitstream -> ASIC GDS -> silicon
```

with why it is needed, how it is installed, and what it can and cannot prove.
The companion installer is `packaging/toolchains/install.sh`.

## 1. Evidence rule

A tool being installed is not evidence. Evidence is a named command and its
output:

- a build is not a run;
- a bitstream is not an FPGA run;
- an FPGA run is not silicon;
- a GDS is not a tested chip;
- no tool here changes a registry row: every algorithm stays `draft`.

## 2. Tool inventory by layer

### 2.1 Core build and verification (installed)

| Tool | Why | Version |
| --- | --- | --- |
| Rust toolchain | every library crate | 1.100.0 (pinned) |
| GCC/Clang, CMake, Ninja, Make | C/C++ firmware, shims, RTL harnesses | host packages |
| Kani | bounded proofs for arithmetic and bounds | 0.68.0 |
| Miri | UB/provenance checks | nightly-2026-08-21 |
| Valgrind (+ Callgrind) | ctgrind and constant-time counts | host package |
| cargo-deny, cbindgen, cargo-fuzz | supply chain, C header, fuzzing | cargo-installed |

### 2.2 Execution and emulation (installed or apt)

| Tool | Why | Installed here |
| --- | --- | --- |
| qemu-system-riscv32 | run bare-metal RV32 firmware without hardware | yes |
| qemu-system-riscv64/aarch64/x86_64 | other machine models | yes |
| qemu-user (aarch64, riscv64, s390x) | run cross-built Linux test binaries | yes |
| aarch64-linux-gnu-gcc | aarch64 Linux cross builds | yes (C only; no g++) |
| riscv64-unknown-elf-g++ | RV32/RV64 bare-metal C++ (`-march=rv32imac -mabi=ilp32` verified) | yes |
| RISC-V Linux GCC | riscv64 Linux execution | via installer |
| s390x Linux GCC | big-endian execution | via installer |
| arm-none-eabi-gcc + qemu-system-arm | Cortex-M builds/runs (C only; no packaged g++) | via installer |

### 2.3 RTL simulation (installed)

| Tool | Why | Version |
| --- | --- | --- |
| Verilator | fast functional co-simulation of the RTL against firmware/host harness | 5.020 |
| Icarus Verilog | quick directed testbenches, independent of Verilator | 12.0 |
| GTKWave | inspect waveforms when a trace mismatches | host package |

### 2.4 Synthesis and FPGA (partly installed)

| Tool | Why | Installed here |
| --- | --- | --- |
| Yosys | RTL elaboration, synthesis, resource estimation, generic netlist | 0.33 |
| nextpnr-ice40 | place and route for iCE40 | 0.6 |
| nextpnr-ecp5 | place and route for ECP5 | 0.6 |
| nextpnr-gowin | place and route for Gowin | via installer |
| fpga-icestorm (`icepack`, `iceprog`) | iCE40 bitstream packing and programming | via installer |
| Project Trellis (`ecppack`, `ecppll`) | ECP5 bitstream packing (nextpnr-ecp5 does not emit it) | installer component `ecp5` |
| Ap Y Cu La | Gowin chip database consumed by nextpnr-gowin | installer component `gowin` |
| openfpgaloader | program a board | via installer; needs a board |

### 2.5 PDK and ASIC (not installed; installer components)

| Tool | Why | Installer |
| --- | --- | --- |
| SKY130 PDK | standard cells, I/O, timing/power views, DRC/LVS decks, SRAM macros - no GDS flow exists without it | `pdk` (volare) |
| OpenROAD | floorplan, placement, CTS, STA, global and detailed routing, GDS, DRC/LVS handoff | `asic` (OpenROAD-flow-scripts) |
| OpenLane 2 | flow orchestration and signoff recipes on top of OpenROAD/Yosys | `asic` (Python venv) |
| Magic | layout editing, DRC, extraction | apt |
| Netgen | LVS | apt |
| KLayout | GDS inspection and DRC scripts | apt |
| ngspice | analog/standard-cell characterization | apt |

## 3. Installation

### 3.1 apt prerequisites

The installer never runs `sudo`. It prints the exact command when packages
are missing. To see the list for a component:

```bash
packaging/toolchains/install.sh --apt-deps all
```

For everything:

```bash
sudo apt-get update && sudo apt-get install -y \
  g++-aarch64-linux-gnu libc6-dev-arm64-cross \
  gcc-s390x-linux-gnu g++-s390x-linux-gnu libc6-dev-s390x-cross \
  gcc-riscv64-linux-gnu g++-riscv64-linux-gnu libc6-dev-riscv64-cross \
  gcc-arm-none-eabi qemu-system-arm \
  fpga-icestorm openfpgaloader nextpnr-gowin \
  magic netgen klayout ngspice golang-go
```

### 3.2 Rust targets

```bash
rustup target add aarch64-unknown-linux-musl riscv64gc-unknown-linux-gnu \
  riscv64gc-unknown-linux-musl aarch64-linux-android \
  armv7-linux-androideabi x86_64-linux-android
```

### 3.3 Non-apt components

```bash
packaging/toolchains/install.sh pdk   --prefix "$HOME/.local/pq-toolchain"
packaging/toolchains/install.sh ecp5  --prefix "$HOME/.local/pq-toolchain"
packaging/toolchains/install.sh gowin --prefix "$HOME/.local/pq-toolchain"
packaging/toolchains/install.sh asic  --prefix "$HOME/.local/pq-toolchain"
```

Every command also supports `--dry-run`.

Version selection is overridable and deliberate:
`OPENROAD_FLOW_SCRIPTS_TAG`, `OPENLANE_PIP_SPEC`, `VOLARE_PIP_SPEC`,
`SKY130_PDK_VERSION`, `PRJTRELLIS_TAG`, `APYCULA_PIP_SPEC`. The SKY130 default
is the newest volare release at the time of writing
(`c6d73a35f524070e85faff4a6a9eef49553ebc2b`, 2025-08-09); pin the others in CI
before relying on a result.

## 4. Resource requirements

| Item | Requirement | This host |
| --- | --- | --- |
| Disk for SKY130 PDK | several GB | 773 GiB free |
| Disk for OpenROAD build | tens of GB | 773 GiB free |
| RAM for OpenROAD build | 8 GiB comfortable | 3.8 GiB total (tight) |
| RAM for real PnR | 16-32 GiB recommended | 3.8 GiB (not sufficient for large blocks) |
| Time | OpenROAD build 1-3 h on 4 cores; PDK download minutes to an hour | - |
| FPGA | a supported iCE40/ECP5/Gowin board | none attached |
| ASIC | a PDK and the physical-design tools above | PDK/tools not installed |

## 5. Why each piece is where it is

- **Simulation before synthesis.** A register-schema stub simulated in
  Verilator proves the firmware/MMIO contract before any area or timing
  question exists. iverilog is kept as an independent simulator so a
  Verilator-specific artifact cannot masquerade as RTL correctness.
- **FPGA before ASIC.** nextpnr reports real routing and timing for a concrete
  device and produces a bitstream, which is the cheapest way to catch
  clock/reset and I/O mistakes. It still says nothing about an ASIC.
- **PDK before OpenROAD.** OpenROAD cannot map to cells without a PDK. Volare
  installs SKY130 reproducibly into `PDK_ROOT` instead of scattering files.
- **Trellis before ECP5 bitstreams.** nextpnr-ecp5 emits a routed design;
  `ecppack` turns it into the bitstream.
- **Apycula before Gowin.** nextpnr-gowin needs the chip database for device
  geometry and routing.
- **Magic/Netgen/KLayout/ngspice** are signoff and characterization tools:
  DRC, LVS, GDS inspection and analog simulation. They are useless without
  the PDK but cheap to install now.

## 6. What remains blocked, and why

| Item | Blocker |
| --- | --- |
| FPGA run / HIL | no board attached, no programmer target |
| ASIC GDS | PDK and OpenROAD/OpenLane not installed here; RAM is marginal for real blocks |
| Silicon / PVT / side-channel | no fabricated chips |
| Android emulator | host has 3.8 GiB RAM; emulator requires at least 4 GiB |
| Commercial MISRA C++:2023 checker | not available |

## 7. Supply-chain rules

- Install only from the official upstreams named in the installer.
- Do not run the installer as root; only the printed apt command needs sudo.
- Pin versions in CI (`*_TAG`, `*_PIP_SPEC`, `SKY130_PDK_VERSION`) and record
  the resolved versions with the evidence.
- The PDK and EDA tools are large third-party binaries; they are outside the
  PQCore crate policy and must never be linked into a shipped library.
