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
| CAST-3 | SHA3-256 | `abc` |
| CAST-4 | SHAKE128 | empty input, 32-byte output |
| CAST-5 | HMAC-SHA256 | key `key`, RFC 4231-style message |
| CAST-6 | HMAC_DRBG-SHA256 | fixed entropy/nonce, 32-byte output |

Every expected value was independently produced with Python `hashlib`/`hmac`
and is embedded in `crates/module/pqcore-module/src/self_test.rs` (see the source for
the exact arrays). A CAST failure returns `PQCORE_SELF_TEST_FAILED`, latches
`Error`, and zeroizes the DRBG.

## 3. On-demand self-test

`Operational::self_test` / `pqcore_module_self_test` re-runs the CASTs while
operational. Failure latches `Error`.

## 4. Pairwise consistency tests

Not implemented. No key-generation service exists in this pass; PCTs become
applicable when ML-KEM/ML-DSA key generation is registered. This is an open
gap for validation (PQC-FIPS-005).

## 5. DRBG health tests

Instantiation is a CAST; reseed and generate return typed errors on entropy
failure or reseed-limit exhaustion. Continuous health tests of the entropy
source belong to the platform adapter's assessment.

## 6. Error behavior

`Error` is terminal in ABI 1: no cryptographic output is produced, and
`operational()` returns `PQCORE_INVALID_STATE`. Zeroization happens before the
error is latched.
