# Self-test table (draft)

## 1. Software integrity test

- Runs before any cryptographic service, from `Uninitialized` into
  `SelfTesting`.
- Streams the module image from an `IntegrityRegion`, hashes with SHA-256, and
  compares with the expected digest using the constant-time `eq_bytes`.
- On mismatch or read failure: latch `Error`, zeroize the DRBG, return
  `PQCORE_INTEGRITY_FAILED` (or the region error).
- Open decision D-P4: the exact CMVP-accepted mechanism for a Rust binary
  (linker-section markers versus whole-image check) is not settled. This
  scaffold implements a whole-image digest region; the platform supplies the
  bytes and expected digest.

## 2. Cryptographic algorithm self-tests (CASTs)

| ID | Algorithm | KAT |
| --- | --- | --- |
| CAST-1 | SHA-256 | `abc` |
| CAST-2 | SHA-512 | `abc` |
| CAST-3 | SHA-224 | `abc` |
| CAST-4 | SHA-384 | `abc` |
| CAST-5 | SHA-512/224 | `abc` |
| CAST-6 | SHA-512/256 | `abc` |
| CAST-7 | SHA3-224 | `abc` |
| CAST-8 | SHA3-256 | `abc` |
| CAST-9 | SHA3-384 | `abc` |
| CAST-10 | SHA3-512 | `abc` |
| CAST-11 | SHAKE128 | empty input, 32-byte output |
| CAST-12 | SHAKE256 | empty input, 32-byte output |
| CAST-13 | HMAC-SHA256 | key `key`, RFC 4231-style message |
| CAST-14 | HMAC_DRBG-SHA256 | fixed entropy/nonce, 32-byte output |
| CAST-15 | ML-KEM-512 | Dart `pqcrypto` first KAT record; SHA-256 over `pk || sk || ct || ss` |
| CAST-16 | ML-KEM-768 | same construction |
| CAST-17 | ML-KEM-1024 | same construction |
| CAST-18 | ML-DSA-44 | Dart `pqcrypto` first pure KAT record; SHA-256 over `pk \|\| sk \|\| sig` |
| CAST-19 | ML-DSA-65 | same construction |
| CAST-20 | ML-DSA-87 | same construction |
| CAST-21 | SLH-DSA-SHA2-128f | fixed `xi`, deterministic sign of a fixed message; SHA-256 over `pk \|\| sk \|\| sig` |

Every expected value was independently produced with Python `hashlib`/`hmac`
and is embedded in `crates/module/pqcore-module/src/self_test.rs` (see the source for
the exact arrays). A CAST failure returns `PQCORE_SELF_TEST_FAILED`, latches
`Error`, and zeroizes the DRBG.

## 3. On-demand self-test

`Operational::self_test` / `pqcore_module_self_test` re-runs the CASTs while
operational. Failure latches `Error`.

## 4. Pairwise consistency tests

ML-KEM key generation runs a pairwise consistency test (encapsulate to the
generated key, decapsulate, compare shared secrets), and ML-DSA key
generation signs and verifies a fixed message with the new key. A PCT failure
latches `Error`. The tests are local evidence, not a validation claim
(PQC-FIPS-005).

## 5. DRBG health tests

Instantiation is a CAST; reseed and generate return typed errors on entropy
failure or reseed-limit exhaustion. `pqcore-entropy` provides continuous
health tests and conditioning for platform sources, but the test parameters
remain part of each source's assessment and no SP 800-90B validation exists.

## 6. Error behavior

`Error` is terminal in ABI 1: no cryptographic output is produced, and
`operational()` returns `PQCORE_INVALID_STATE`. Zeroization happens before the
error is latched.
