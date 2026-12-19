# FIPS 202 example corpus

Checked-in normalized NIST FIPS 202 example values imported from the local
Dart `pqcrypto` project (`test/data/FIPS202/`) on 2026-12-19. Original NIST
source: <https://csrc.nist.gov/projects/cryptographic-standards-and-guidelines/example-values>.
The upstream Dart `pqcrypto` repository is MIT-licensed (`Copyright (c) 2025
Turkana Nation`); see `../mlkem/LICENSE.pqcrypto`. The normalized JSON files
carry the source PDF URL and PDF SHA-256 for every record.

| File | SHA-256 |
| --- | --- |
| `all_examples.json` | `3b8785a5245bdca5f736eff36f67f9041299b6de6a7ae37377669fe278225938` |
| `byte_aligned_vectors.json` | `c9e28aa2ee2a1e71beaceb4986f297b444df8035690e3356159267e2800bbb67` |
| `shake_truncation.json` | `8ba4aaac8571cc3831b54932b591dab60be00cad8d8cb95ff362e0525d0af48f` |
| `manifest.json` | `b3d890ca6972bf9db69900710f1e4124214485bcb46a7ea8b10737146c32ec41` |

The first three hashes match the `normalized` records in `manifest.json`.

## Contents

- `all_examples.json`: 36 NIST examples for SHA3-224/256/384/512 and
  SHAKE128/256 at message lengths 0, 5, 30, 1600, 1605, and 1630 bits. Bit
  messages are in NIST absorption order. PQCore's public sponge API is
  byte-aligned; the harness runs the 12 byte-aligned records (0 and 1600
  bits) and verifies every other record is one of the known non-byte-aligned
  NIST cases rather than silently skipping it.
- `byte_aligned_vectors.json`: 12 earlier byte-aligned records (0 and
  1600-bit messages). SHAKE records keep the first 64 output bytes.
- `shake_truncation.json`: 9 SHAKE128 empty-message outputs with bit lengths
  4088 through 4096. For non-byte lengths the FIPS 202 hex convention leaves
  unused high bits of the final byte zero; the harness compares the full
  bytes and verifies those zero bits.
- `manifest.json`: source PDF names, URLs, and SHA-256 values.

Consumers: `crates/tools/pqcore-vectors/` (checked-in corpus runner and
independent `sha3` oracle cross-check) and `crates/core/pqcore-hash/tests/`.
No file here is evidence of CAVP/ACVP validation or a FIPS 140-3 certificate.
