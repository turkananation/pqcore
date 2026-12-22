# OpenLane config (template only, never run here)

`config.template.json` targets the OpenLane 1.x "Classic" flow and has not been
executed on this host. It is a configuration contract, not an ASIC result: no
GDS, no DRC, no LVS and no signoff exists.

## Exact missing prerequisites

The host has none of the following:

- **SKY130 PDK** (`sky130A`) under `$PDK_ROOT`, including the `sky130_fd_sc_hd`
  standard-cell library, tech files, Magic tech file and KLayout layers. Install
  with volare (`volare fetch sky130A`) or the OpenLane PDK installer.
- **OpenLane 1.x** (Classic) at `$OPENLANE_ROOT`, with its Tcl flow and pinned
  tool versions. OpenLane 2 uses `config.yaml`, so this JSON template would
  need porting first.
- **OpenROAD** (floorplan, placement, CTS, routing, STA).
- **Magic** (layout, DRC, GDS streamout) and its SKY130 tech file.
- **Netgen** (LVS) plus the SKY130 standard-cell netlists.
- **KLayout** (GDS viewing and streamout checks).
- **Yosys** is present (0.33), but OpenLane expects its own pinned build.
- **Docker or a fully populated native toolchain**, if using the OpenLane
  container flow.

## Once installed

```bash
export PDK_ROOT=/path/to/pdk
export OPENLANE_ROOT=/path/to/openlane
cd "$OPENLANE_ROOT"
make mount   # container flow
# inside the container:
./flow.tcl -design /path/to/pqcore/hw/asic/openlane \
           -config config.template.json
```

The design is the register stub, not a full accelerator. `DIE_AREA` and
`CORE_AREA` are placeholder floorplan hints and must be resized for the
chosen standard-cell library. The design has no pad ring and no DFT/scan
configuration: a real chip needs `chip_io`/padring cells, a reset synchronizer
(async assert, sync deassert) and scan insertion with a test clock before any
tapeout discussion.
