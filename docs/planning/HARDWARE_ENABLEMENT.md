# Hardware enablement: boot, simulation, FPGA, ASIC and the plug-and-play API

Status: design. Host simulation only. No RTL product exists, no FPGA board is
attached, no ASIC PDK is installed, and no silicon has been tested. Nothing
here is a FIPS, CC, EUCC or MISRA compliance claim.

Tool requirements and their rationale are recorded in
`docs/HARDWARE_TOOLCHAIN.md`; `packaging/toolchains/install.sh` installs the
non-apt pieces.

## 1. Measured environment (this host, 2026-12-22)

| Capability | Present | Evidence |
| --- | --- | --- |
| RTL simulation | yes | Verilator 5.020, iverilog 12.0, GTKWave |
| Logic synthesis | yes | Yosys 0.33 |
| FPGA place and route | yes (build only) | nextpnr-ice40 0.6, nextpnr-ecp5 0.6 |
| FPGA programming | no | no `openfpgaloader`, no board |
| ASIC physical design | no | no OpenROAD/OpenLane and no SKY130 PDK (neither is in apt); Magic, Netgen, KLayout and ngspice are apt-installable but not installed |
| Full-system emulation | yes | qemu-system-riscv32/riscv64/aarch64/x86_64 8.2.2 |
| RV32 bare-metal C++ | yes | riscv64-unknown-elf-g++ 13.2.0, `-march=rv32imac -mabi=ilp32` produced `elf32-littleriscv` |
| Firmware C++ for ARM | no | aarch64-linux-gnu-gcc exists but no g++ |
| Rust firmware targets | yes | riscv32imac-none-elf, thumbv7em, aarch64-linux-gnu, s390x, wasm |
| Host resources | 4 cores, 3.8 GiB RAM, 773 GiB free disk | |

## 2. What each layer can prove here

| Layer | Runs on this box | What it proves | What it does not prove |
| --- | --- | --- | --- |
| x86_64 host-sim ELF | yes | firmware logic, freestanding profile, stack/heap/no-libc traps | anything about a real CPU or device |
| RV32IMAC under qemu-system-riscv32 | yes | a real RISC-V bare-metal entry, linker script, startup and UART/test-exit path | timing, interrupts on silicon, PQ accelerator behavior |
| Verilator RTL co-simulation | yes, once RTL exists | MMIO/register contract between firmware and a synthesized accelerator model | silicon timing, analog behavior |
| iCE40/ECP5 bitstream | yes (build only) | the RTL synthesizes, maps, meets timing on a chosen device | that it runs on a board |
| ASIC GDS | no | - | tool and PDK blocked |

## 3. Shared contracts (the plug-and-play API)

Five contracts already exist or are added here. A backend is "plug and play"
when it implements the same contracts as the software backend and is selected
by configuration, never by a silent fallback.

1. **MMIO contract**: `pqforge_hal/register_schema.toml` is the single source
   of truth for the 64 KiB accelerator window. Firmware vendors the generated
   C++ header; RTL implements the same offsets; the simulator exposes the same
   address space.
2. **Transport contract**: `pqforge_hal_transport::Transport` on the host and
   `pqfw::hal::IMmio` on the device. A Verilator transport implements the
   host side; a firmware MMIO driver implements the device side.
3. **Accelerator contract**: `pqcore_hw_backend::KernelAccelerator` and its
   per-algorithm traits (`KeccakAccelerator`, `MlDsaAccelerator`, ...).
   Only `KernelRepresentation::Plain` is ever accepted; `Masked` is rejected
   until a masked implementation exists.
4. **Trace contract** (new, owned by pqverify): a fixed-width
   `TraceRecord { stage, sequence, kind, digest }` chained with SHA3-256.
   RTL, firmware and PQCore emit records; pqverify compares them with the
   golden model and latches the first mismatch.
5. **Backend descriptor**: `BackendKind { Software, Verilator, Fpga, Silicon }`
   plus the `pqforge_hal` `Capabilities` exchange (ABI version, family mask,
   max input/output bytes, ring depth). A backend that is compiled out
   returns a typed `HardwareRequired` error; it never degrades silently.

## 4. Boot architecture decision

- **Primary bare-metal target: RISC-V RV32IMAC on qemu-system-riscv32
  `virt`.** Toolchain, emulator and Rust target are all present. The firmware
  is C++ and freestanding, so it needs no libc.
- **Memory map** (qemu `virt`): RAM at `0x8000_0000`, 16550 UART0 at
  `0x1000_0000`, SiFive test finisher at `0x0010_0000`.
- **Startup**: `_start` sets `sp` from a linker symbol, clears `.bss`, calls the
  application, writes a pass/fail word to the test finisher, then parks.
- **Stack**: 64 KiB normative budget, unchanged.
- **Secondary target**: the existing x86_64 host-sim ELF (`Makefile.pqfw
  firmware` / `run-firmware`), which remains the fast logic test.
- The same application binary shape is intended to run later on an FPGA
  soft-core, so the boot code is kept in `bsp/<target>/` behind the HAL.

## 5. Simulation stack

- `hw/rtl/`: RTL modules. First module is a CSR/mailbox register stub
  generated from the register schema's window layout, exposing ABI version,
  hardware id, capabilities, status, the zeroize magic strobe and ring
  doorbells.
- `hw/sim/verilator/`: a C++ testbench that instantiates the RTL, exposes
  `mmio_read(offset)`/`mmio_write(offset, value)` to the host harness, and
  emits trace records at each transaction.
- `hw/cosim/`: the bridge that drives the firmware's `IMmio` implementation
  against the Verilator model and feeds the trace into pqverify.
- Milestone: the RV32 firmware boots under qemu, initializes the HAL against
  the simulated register window, and pqverify verifies the trace transcript.

## 6. FPGA path (build-only on this host)

- Primary device family: iCE40 (nextpnr-ice40), secondary ECP5
  (nextpnr-ecp5).
- Flow: `yosys synth_ice40` -> `nextpnr-ice40 --json --pcf --asc` ->
  `icepack` bitstream.
- Deliverables now: pin-constraint template, clock constraint, bitstream,
  resource and timing reports.
- Missing for real use: a board and `openfpgaloader`. Once present, the same
  bitstream is programmed and the PQ trace is captured over the board's
  transport, which is the HIL step recorded in `HARDWARE_EVIDENCE.md`.

## 7. ASIC path

Blocked on this host: no PDK, no OpenROAD/OpenLane, and no physical-design
tools installed (Magic/Netgen/KLayout/ngspice are apt-installable but absent).
The enablement work is the flow contract, not a GDS:

- `hw/asic/openlane/config.template.json` with clock period, floorplan
  hints, power/ground pads and the SKY130 platform name;
- reset/clock/DFT requirements and the pad ring interface;
- the exact prerequisites to install before an OpenLane run;
- Yosys generic gate-level synthesis for an area estimate only.

Tool installation is scripted in `packaging/toolchains/install.sh` and
documented in `docs/HARDWARE_TOOLCHAIN.md`. No tapeout, signoff or yield claim
exists, and none is made here.

## 8. Ordered milestones

| Id | Milestone | Evidence |
| --- | --- | --- |
| M1 | RV32 firmware boots under qemu-system-riscv32 | UART banner + test finisher exit 0 |
| M2 | Verilator CSR stub simulates the register schema | testbench read/write assertions |
| M3 | Firmware talks to the Verilator model through `IMmio` | MMIO trace of boot |
| M4 | Trace records emitted and verified by pqverify | first-mismatch report (none expected) |
| M5 | iCE40 bitstream built | timing and resource report |
| M6 | ASIC flow config + generic netlist | documented, PDK blocked |
| M7 | Backend registry selects Software/Verilator; FPGA/ASIC stubs fail typed | unit tests |

## 9. Honest limits

- qemu models a generic RISC-V machine, not the PQForge device: no PQ
  accelerator, clock accuracy, power, tamper or OTP physics.
- Verilator is functional simulation, not timing-accurate and not a
  side-channel model.
- A bitstream build is not an FPGA run; without a board there is no HIL.
- ASIC work stops at configuration until a PDK and the physical-design tools
  are installed.
- Nothing here changes a registry row: all algorithms remain `draft`.
