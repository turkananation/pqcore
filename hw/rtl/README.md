# RTL

`pqforge_csr.sv` is a synthesizable CSR/mailbox register stub for the PQForge
accelerator CSR window (4 KiB at accelerator offset `0x0000`). Every register
defined for the `csr` window in `pqforge_hal/register_schema.toml` is decoded
at its exact byte offset, with the bit positions from that schema:

| Offset | Register | Stub behavior |
| --- | --- | --- |
| `0x000` | `CSR_CTRL` | `START` and `IRQ_ENABLE` stored; `RESET` and `ZEROIZE` are self-clearing strobes |
| `0x004` | `CSR_STATUS` | read-only live `{KEY_VAULT_LOCKED, FAULT, DONE, BUSY, READY}` |
| `0x008` | `CSR_IRQ` | write-one-to-clear latch |
| `0x00C` | `CSR_IRQ_ENABLE` | read/write |
| `0x010` | `CSR_COMMAND` | read/write |
| `0x014` | `CSR_ERROR` | read/write |
| `0x018` | `CSR_SEQUENCE` | read/write |
| `0x01C` | `CSR_DESCRIPTOR_ADDR` | read/write |
| `0x020` | `CSR_COMPLETION_ADDR` | read/write |
| `0x024` | `TAMPER_STATUS` | hardware-set sources, write-one-to-clear |
| `0x028` | `ZEROIZE_TRIGGER` | write `0xDEAD55AA` to pulse the zeroize strobe |
| `0x02C` | `WATCHDOG_KICK` | stores only the documented alternating sequence |
| `0x030` | `FAULT_INJECT_DIAG` | unlock magic, refused while `PRODUCTION_LOCKED` (default) |
| `0x034` | `H2D_HEAD_DOORBELL` | read/write, driven out as a port |
| `0x038` | `H2D_TAIL_DOORBELL` | read/write, driven out as a port |
| `0x0F8` | `CAPABILITIES` | read-only, stub extension (see below) |
| `0x0FC` | `CSR_VERSION` | read-only `{hardware id 0x5046, ABI version 1}` |

`0x0F8 CAPABILITIES` is a local bring-up extension: `bit0` CSR, `bit1` H2D ring
doorbell, `bit2` zeroize, `bit3` tamper latch, `bit4` watchdog. It is not in
`register_schema.toml` yet and must be added there before firmware depends on
it.

The interface is a 32-bit MMIO slave (`mmio_valid/write/addr/wdata`,
`mmio_ready`, one-cycle `mmio_rvalid/rdata`) with a registered read response.
The zeroize strobe is a registered one-cycle pulse asserted the cycle after the
accepted write; it clears the volatile CSR state. `STATUS` is read-only in the
stub even though the schema omits an access policy (default read/write).

Not implemented in this stub: the H2D descriptor ring RAM, the mailbox,
instruction and shared-I/O windows, the key vault, OTP, and any accelerator
datapath. It contains no key storage and no cryptographic logic, and no
silicon, timing or side-channel property is claimed.

Commands:

```bash
python3 hw/rtl/check_csr_map.py # cross-check map against pqforge_hal schema
make -C hw/sim/verilator run    # Verilator MMIO testbench
make -C hw/fpga/ice40 all      # iCE40 HX8K bitstream (build only)
make -C hw/asic generic       # generic Yosys cell count
```

`check_csr_map.py` reads `../pqforge_hal/register_schema.toml` by default
(assuming sibling checkouts) and exits 0 only when every CSR register offset,
the ABI version, the hardware ID and the policy constants match the RTL.
Observed: `PASS: 26 register-map items`.
