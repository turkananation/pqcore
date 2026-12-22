# Verilator MMIO testbench

`tb_pqforge_csr.cpp` instantiates `hw/rtl/pqforge_csr.sv` and drives the MMIO
bus directly: no firmware, no co-simulation bridge and no timing model.

```bash
make run     # build with Verilator and execute the assertions
make lint    # Verilator -Wall lint only
make clean
```

Observed on this host (Verilator 5.020, 2026-12-22):

- `make run`: `PASS: 112 MMIO checks`, exit 0.
- `make lint`: no warnings.

Covered: reset values of every implemented register, `VERSION` ABI version and
hardware ID, capability bits, read/write readback, live `STATUS` bits, tamper
write-one-to-clear, zeroize magic vs non-magic writes, the one-cycle zeroize
strobe, zeroize state clearing, `CTRL.ZEROIZE`, production-locked fault
injection, and the doorbell side-effect outputs.

Not covered: timing, the mailbox/instruction/shared-I/O/key-vault windows, the
H2D ring memory, firmware interaction (`hw/cosim/` is still empty), and any
hardware behavior. Verilator is functional simulation only.
