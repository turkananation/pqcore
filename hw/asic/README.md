# ASIC

No PDK and no physical-design tools are installed on this host, so no ASIC
flow runs here. Two things exist:

1. `hw/asic/openlane/config.template.json` - an OpenLane (Classic, JSON)
   configuration template for the CSR stub. It has never been executed;
   prerequisites are listed in `openlane/README.md`.
2. `hw/asic/Makefile` - generic, technology-independent Yosys synthesis for a
   cell-count estimate only.

```bash
make -C hw/asic generic
```

Observed on this host (Yosys 0.33, 2026-12-22), log in
`hw/asic/build/generic_synth.log`:

- 1351 generic cells: 362 flip-flops (`$_DFFE_PN0P_` 322, `$_DFF_PN0_` 40) and
  989 combinational cells.

That is a cell count from Yosys generic gates, not an area in µm², not a
timing number and not a netlist for any standard-cell library. There is no
GDS, no DRC, no LVS and no signoff, and none is claimed.
