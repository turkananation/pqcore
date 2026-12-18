# Constant-time verification

Current evidence:

- Coding rules and secret types (`pqcore-secret`, `docs/` review).
- Branchless masks in `pqcore-ct` with unit tests and Kani harnesses where
  listed in `docs/RESULTS.md`.
- The variable-time inventory in `VARIABLE-TIME.md`.

Planned evidence (not run here):

- dudect-style timing tests on `std` targets (informational only).
- ctgrind-style memory-tag checking on hot paths.
- Disassembly review of secret-dependent code for each supported target.

No claim of measured constant-time behavior is made for any target.
