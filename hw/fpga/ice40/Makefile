# iCE40 HX8K build-only flow for the PQForge CSR stub.
#
# Produces an iCE40 bitstream plus a nextpnr timing/utilization report.
# This is build evidence only: no board is attached, so nothing is
# programmed and no hardware-in-the-loop result exists.

YOSYS   ?= yosys
NEXTPNR ?= nextpnr-ice40
ICEPACK ?= icepack

TOP     := pqforge_csr
RTL     := ../../rtl/pqforge_csr.sv
BUILD   := build
DEVICE  ?= --hx8k
PACKAGE ?= ct256
FREQ    ?= 48
PCF     ?=

NEXTPNR_FLAGS := $(DEVICE) --package $(PACKAGE) --freq $(FREQ)
ifneq ($(PCF),)
NEXTPNR_FLAGS += --pcf $(PCF) --pcf-allow-unconstrained
endif

.PHONY: all synth pnr bitstream reports clean

all: bitstream reports

$(BUILD):
	mkdir -p $(BUILD)

synth: $(BUILD)/$(TOP).json

$(BUILD)/$(TOP).json: $(RTL) | $(BUILD)
	$(YOSYS) -q -p "read_verilog -sv $(RTL); synth_ice40 -top $(TOP) -json $@"

pnr: $(BUILD)/$(TOP).asc

$(BUILD)/$(TOP).asc: $(BUILD)/$(TOP).json
	$(NEXTPNR) $(NEXTPNR_FLAGS) --json $< --asc $@ \
		--report $(BUILD)/$(TOP).report.json

bitstream: $(BUILD)/$(TOP).bin

$(BUILD)/$(TOP).bin: $(BUILD)/$(TOP).asc
	$(ICEPACK) $< $@

reports: $(BUILD)/$(TOP).report.json

clean:
	rm -rf $(BUILD)
