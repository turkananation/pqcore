# ML-KEM KAT corpus

These files are copied without modification from the sibling Dart `pqcrypto`
repository (`test/data/MLKEM/`, MIT License, copyright 2025 Turkana Nation;
see `LICENSE.pqcrypto`). They are FIPS 203 known-answer vectors with 1000
records per parameter set.

| File | Vectors | SHA-256 |
| --- | --- | --- |
| `kat_MLKEM_512.rsp` | 1000 | `783106e35afb1ab9aba557630f5380f3ffa40b83abfbe75a03059b5986702017` |
| `kat_MLKEM_768.rsp` | 1000 | `6ecab47c229a80b85afd8e9b1b76e604317b2505ac35382b0e288116e1ba860a` |
| `kat_MLKEM_1024.rsp` | 1000 | `ed23c551c53761649a2dd9573eda2f49f58285675d639fe8c0d585e21f37896c` |

Each record has `count`, `z`, `d`, `msg`, `seed`, `pk`, `sk`, `ct`, `ss`,
`ct_n`, and `ss_n`. The harness checks:

- key generation from `d || z` (`pk`, `sk`);
- deterministic encapsulation from `msg` (`ct`, `ss`);
- valid decapsulation (`ss`);
- implicit rejection for the invalid ciphertext `ct_n` (`ss_n`).

The vectors do not claim to cover every FIPS 203 input-check case; dedicated
negative tests live in `crates/algos/pqcore-mlkem/tests/`.

## ACVP corpus

The `acvp/` directories are copied without modification from the same Dart
`pqcrypto` ACVP test sources (`test/...`, MIT License, copyright 2025 Turkana
Nation; see `LICENSE.pqcrypto`). They are ACVP-style prompt/expectedResults
pairs, not a NIST ACVP session transcript and not a certificate.

| File | SHA-256 |
| --- | --- |
| `acvp/ML-KEM-keyGen-FIPS203/prompt.json` | `3f9ce34f6c836c77958bad2729e837c3b213f44ac36c3065976e7acca6389523` |
| `acvp/ML-KEM-keyGen-FIPS203/expectedResults.json` | `a253d0ad91c95ebea5b409673defef0aa49d65d4ed72286399e2e798ddf073a4` |
| `acvp/ML-KEM-encapDecap-FIPS203/prompt.json` | `998e22dfb12efb14ce9fdff911ca634b13612819a1806f25da69adba7e16db91` |
| `acvp/ML-KEM-encapDecap-FIPS203/expectedResults.json` | `9089ec6ff2424da9f2782b89b2f831a329a3e28d6e5e24b802b78ff36ac61cdf` |

The host-only runner in `crates/tools/pqcore-vectors/src/mlkem.rs` validates
the exact schema, pairs each prompt group with its expected result group, and
executes key generation, encapsulation, decapsulation, encapsulation-key
checks, and decapsulation-key checks. Current counts: 75 keyGen, 75
encapsulation, 30 decapsulation, 30 encapsulation-key checks, and 30
decapsulation-key checks (240 cases total).

Passing these files is evidence of algorithm behavior, not an ACVP
validation. Registry rows remain `draft` until real CAVP/ACVP evidence exists.
