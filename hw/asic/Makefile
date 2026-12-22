# Generic (technology-independent) area estimate for the CSR stub.
#
# This is NOT an ASIC flow: it maps the RTL to Yosys generic gates to count
# cells. There is no PDK, no standard-cell library, no placement, no routing
# and no timing signoff on this host.

YOSYS ?= yosys
RTL   := ../rtl/pqforge_csr.sv
BUILD := build

.PHONY: all generic clean

all: generic

generic:
	mkdir -p $(BUILD)
	$(YOSYS) -p "read_verilog -sv $(RTL); synth -top pqforge_csr; stat" \
		| tee $(BUILD)/generic_synth.log

clean:
	rm -rf $(BUILD)
