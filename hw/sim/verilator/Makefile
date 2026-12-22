# Verilator MMIO testbench for the PQForge CSR stub.

VERILATOR ?= verilator
TOP       := pqforge_csr
RTL       := ../../rtl/pqforge_csr.sv
TB        := tb_pqforge_csr.cpp
BUILD     := obj_dir
BIN       := $(BUILD)/V$(TOP)

.PHONY: all run lint clean

all: run

$(BIN): $(RTL) $(TB)
	$(VERILATOR) --cc --exe --build --top-module $(TOP) -Wall -Wno-fatal \
		--Mdir $(BUILD) -CFLAGS "-O2 -std=c++17" \
		$(RTL) $(TB)

run: $(BIN)
	./$(BIN)

lint:
	$(VERILATOR) --lint-only --top-module $(TOP) -Wall $(RTL)

clean:
	rm -rf $(BUILD)
