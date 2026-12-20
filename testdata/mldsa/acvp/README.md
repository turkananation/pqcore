# ML-DSA ACVP corpus

These directories are copied without modification from the sibling Dart
`pqcrypto` repository (`test/data/ACVP/ML-DSA-*-FIPS204/`, MIT License,
copyright 2025 Turkana Nation; see `../LICENSE.pqcrypto`). They are ACVP-style
prompt/expectedResults pairs, not a NIST ACVP session transcript, and they are
not a certificate or validation claim.

| File | SHA-256 |
| --- | --- |
| `ML-DSA-keyGen-FIPS204/prompt.json` | `43e81ad820e495dbcad086fe27c1008393a8c32100bbbff77c558c3f06dcefef` |
| `ML-DSA-keyGen-FIPS204/expectedResults.json` | `361f47ca19d592adcc66ff2cb591686ad785fea157b295648738bed6921a68df` |
| `ML-DSA-sigGen-FIPS204/prompt.json` | `447749d72817b211160d243311ce32302f3023e59c355b0f70be2bd3e9e7830d` |
| `ML-DSA-sigGen-FIPS204/expectedResults.json` | `228d011bbe274aeb93e22eea1e0d57b78f43795cf6a64fb5ef1e626485a0bedb` |
| `ML-DSA-sigVer-FIPS204/prompt.json` | `e2cba4589389756fa0bea1a7e6837138bf0a81f9d14234c9ee8f6d33caa1654e` |
| `ML-DSA-sigVer-FIPS204/expectedResults.json` | `e1d84ef1b2f35196278ab0b0ed6a46ec62cc03d2dfa92c564199e1999bfb8ea6` |

Coverage: 75 key-generation cases (25 per parameter set), 360 signature
generation cases, and 180 signature verification cases. The sigGen/sigVer
groups exercise the external interface (pure and every one of the twelve
FIPS 204 Table 2 pre-hashes) and the internal interface (with `externalMu`
both true and false), for deterministic and hedged signing.

The host-only runner in `crates/tools/pqcore-vectors/src/mldsa.rs` validates
the exact schema, pairs each prompt group with its expected result group, and
executes every case.
