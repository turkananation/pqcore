# ML-DSA KAT and ACVP corpus

The `.rsp` files are copied without modification from the sibling Dart
`pqcrypto` repository (`test/data/MLDSA/`, MIT License, copyright 2025 Turkana
Nation; see `LICENSE.pqcrypto`). They are FIPS 204 known-answer vectors with
100 records per file: three parameter sets, deterministic and hedged signing,
and the raw, pure, and hashed message-preparation flavours. The file format is
documented in `README.pqcrypto.md`.

| File | SHA-256 |
| --- | --- |
| `kat_MLDSA_44_det_hashed.rsp` | `5adba492db620f455ba1244d8e588c13d0a9e903c9fbc9034535f8f81c02a21a` |
| `kat_MLDSA_44_det_pure.rsp` | `0899c4ef2621e1ef73ebe38f84c9ce9195329b6d0a08ccaee42c8054cdf0b099` |
| `kat_MLDSA_44_det_raw.rsp` | `8a0e6c17c5d0cadb4b889d9337ba554f27e1ae8e5b0f3cb3270879668f260507` |
| `kat_MLDSA_44_hedged_hashed.rsp` | `62eed5e5f89d1b3e04a9389404f4fe666ee6da34b6608517b826d2887650d737` |
| `kat_MLDSA_44_hedged_pure.rsp` | `f56ef4d8ab2c580b93fecfdeb5c94b12941a0d1a25a5dabd9924cae68d2af84a` |
| `kat_MLDSA_44_hedged_raw.rsp` | `ddeaf7cd6dc2a5a63899db97fa57fabe50e0f921c8e2d86675becc7cbe79ce23` |
| `kat_MLDSA_65_det_hashed.rsp` | `72b2b0649076683122d63a5573c4cb180de88811783be1b8daaf7999f13f8583` |
| `kat_MLDSA_65_det_pure.rsp` | `cd64e9993263c34611a0e664de9b371c43c030a4295cb34809d6f496b96d0bd0` |
| `kat_MLDSA_65_det_raw.rsp` | `c331505bc74ccc246b98209ba6de5153fa9686438c480aacd657de1a507ff76e` |
| `kat_MLDSA_65_hedged_hashed.rsp` | `5bee97a9fe9a5578dae0efe1c4ba60a7b9b0f38a946957c89c45233323d59d90` |
| `kat_MLDSA_65_hedged_pure.rsp` | `306a66596b797172bdcc3c03f39ad321460a818f16649352de3d2fa66241709e` |
| `kat_MLDSA_65_hedged_raw.rsp` | `d7e791b21c8fe45fc57690335b24205d18105043cdb3afea0cdfdc24b78390a9` |
| `kat_MLDSA_87_det_hashed.rsp` | `98924d58229a3c10f6f4288bb778a00f0e45cde8e3ca24da30673ce6cd08905c` |
| `kat_MLDSA_87_det_pure.rsp` | `6ffa13735d29adc2f4d5ace33953b4f7763e7090b189953bded7872794b7b2bc` |
| `kat_MLDSA_87_det_raw.rsp` | `4bdc1588889e60169e10f1bc2499756d2a7a5bbbe184cf21762614a7638fafe1` |
| `kat_MLDSA_87_hedged_hashed.rsp` | `b0dd010ff200ff7ef08529b20ded6d5b9a630dca91f7ddac32ceea99bd6b215b` |
| `kat_MLDSA_87_hedged_pure.rsp` | `fbff6a3294aaa56d41072b14f23d5dbb74032ace55639e84e008042aa9682023` |
| `kat_MLDSA_87_hedged_raw.rsp` | `e0fa39132c0683e8665bd5f3479c4acaa4fef4b42f06d257393656eeaf251647` |

Each record has `count`, `xi`, `seed`, `pk`, `sk`, `msg`, `mlen`, `sm`,
`smlen`, `ctx`, and, for hedged files, `rng`. The crate-level smoke tests
check keygen on the first record of each deterministic pure file and one
signature record from the pure (deterministic and hedged), deterministic raw,
and deterministic hashed files; `acvp/` is executed in full by the host-only
`pqcore-vectors` harness.

These vectors are not a NIST ACVP session and do not imply a certificate.
