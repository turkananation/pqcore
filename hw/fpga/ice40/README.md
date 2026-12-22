# iCE40 HX8K FPGA flow (build only)

Synthesizes the CSR stub with `synth_ice40`, places and routes with
`nextpnr-ice40`, and packs the bitstream with `icepack`.

```bash
make -C hw/fpga/ice40 all
# equivalently, in hw/fpga/ice40:
make all                 # HX8K, CT256, 48 MHz constraint
make synth               # Yosys netlist only
make pnr                 # place and route
make bitstream           # .asc -> .bin
make reports             # nextpnr JSON report
make PCF=my_board.pcf all  # once a board pinout exists
```

Defaults: `DEVICE=--hx8k`, `PACKAGE=ct256`, `FREQ=48`.

Observed on this host (Yosys 0.33, nextpnr-ice40 0.6, icepack, 2026-12-22):

- Bitstream: `hw/fpga/ice40/build/pqforge_csr.bin` (135100 bytes), packed from
  `build/pqforge_csr.asc`.
- Timing (`build/pqforge_csr.report.json`): `clk` max frequency 264.55 MHz
  against the 48 MHz constraint, PASS.
- Utilization: 649/7680 logic cells, 190/256 `SB_IO`, 6/8 global buffers,
  0/32 block RAM, 0/2 PLL.
- One warning: no PCF file, so the IOs were placed automatically.

`pqforge_csr.pcf.template` is the pin-constraint template for a real board.
The clock constraint is `FREQ`; the flow accepts a partial PCF with
`--pcf-allow-unconstrained`.

This is build-only evidence. There is no board and no `openfpgaloader` on this
host, so the bitstream is not programmed and there is no hardware-in-the-loop
result. A bitstream build is not an FPGA run.
