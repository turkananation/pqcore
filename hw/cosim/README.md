# Co-simulation

No co-simulation harness exists yet. When RTL lands, this directory will hold
the harness that streams `hw/golden/*.txt` into the RTL simulator and compares
outputs word by word.

Exit criteria (scaffold section 9):

1. Golden vectors proven against an existing open RTL block.
2. Own RTL for Keccak-f and NTT passing the same vectors.
3. `HwBackend` and `SoftBackend` differentially bit-identical.
