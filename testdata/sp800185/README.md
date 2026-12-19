# SP 800-185 example corpus

`examples.json` is copied without modification from the sibling Dart
`pqcrypto` repository (`test/data/SP800185/examples.json`, MIT License,
copyright 2025 Turkana Nation). It contains the NIST SP 800-185 example
values for cSHAKE128/256, KMAC128/256, KMACXOF128/256, TupleHash128/256,
TupleHashXOF128/256, ParallelHash128/256, and ParallelHashXOF128/256,
including the intermediate encodings.

| File | SHA-256 |
| --- | --- |
| `examples.json` | `0056e00d723727c929f41e0ac7459b1ace27752e7cea4b43e128202daf1d31dc` |

The host-only runner `pqcore_vectors::sp800_185::run_corpus()` parses the
corpus and checks every sample's output against the independent
implementation in `crates/tools/pqcore-vectors/src/sp800_185.rs`. The
implementation is deliberately outside the cryptographic boundary: FIPS
203/204/205 do not use SP 800-185.

Passing this corpus is conformance evidence for the sampled inputs, not a
CMVP or FIPS 140-3 validation.
