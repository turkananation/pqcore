# Co-simulation

No co-simulation harness exists yet. The Verilator MMIO testbench in
`hw/sim/verilator/` exercises the CSR stub directly, but it does not drive the
firmware `IMmio` implementation and does not emit trace records for pqverify.

When the harness lands, this directory will bridge firmware MMIO to the
Verilator model and stream `hw/golden/*.txt` into the RTL simulator, comparing
outputs word by word.

Exit criteria (scaffold section 9):

1. Golden vectors proven against an existing open RTL block.
2. Own RTL for Keccak-f and NTT passing the same vectors.
3. `HwBackend` and `SoftBackend` differentially bit-identical.
