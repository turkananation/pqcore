# Service table (draft)

Every service returns `PQCORE_*` status. Cryptographic services also return a
`pqcore_service_output_t` with the approved-service indicator and byte count.

| Service (C ABI) | Rust API | Input | Output | Indicator source | Preconditions |
| --- | --- | --- | --- | --- | --- |
| `pqcore_module_sha256` | `Operational::sha256` | message | 32 B | registry `SHA-256` | Operational |
| n/a (Rust only) | `Operational::sha512` | message | 64 B | registry `SHA-512` | Operational |
| n/a (Rust only) | `Operational::sha224` | message | 28 B | registry `SHA-224` | Operational |
| n/a (Rust only) | `Operational::sha384` | message | 48 B | registry `SHA-384` | Operational |
| n/a (Rust only) | `Operational::sha512_224` | message | 28 B | registry `SHA-512/224` | Operational |
| n/a (Rust only) | `Operational::sha512_256` | message | 32 B | registry `SHA-512/256` | Operational |
| n/a (Rust only) | `Operational::sha3_224` | message | 28 B | registry `SHA3-224` | Operational |
| n/a (Rust only) | `Operational::sha3_256` | message | 32 B | registry `SHA3-256` | Operational |
| n/a (Rust only) | `Operational::sha3_384` | message | 48 B | registry `SHA3-384` | Operational |
| n/a (Rust only) | `Operational::sha3_512` | message | 64 B | registry `SHA3-512` | Operational |
| n/a (Rust only) | `Operational::shake128` | message | XOF bytes | registry `SHAKE128` | Operational |
| n/a (Rust only) | `Operational::hmac_sha256` | key, message | 32 B | registry `HMAC-SHA256` | Operational |
| n/a (Rust only) | `Operational::mlkem512_keygen` | none | pk, sk | registry `ML-KEM-512` | Operational, DRBG seeded, entropy declared |
| n/a (Rust only) | `Operational::mlkem512_encaps` | pk | ct, ss | registry `ML-KEM-512` | Operational, DRBG seeded |
| n/a (Rust only) | `Operational::mlkem512_decaps` | dk, ct | ss | registry `ML-KEM-512` | Operational |
| n/a (Rust only) | `Operational::mldsa44_keygen` | none | pk, sk | registry `ML-DSA-44` | Operational, DRBG seeded, entropy declared |
| n/a (Rust only) | `Operational::mldsa44_sign` | sk, msg, ctx | sig | registry `ML-DSA-44` | Operational, DRBG seeded |
| n/a (Rust only) | `Operational::mldsa44_verify` | pk, msg, ctx, sig | none | registry `ML-DSA-44` | Operational |
| `pqcore_slhdsa128f_keygen` | `Operational::slhdsa128f_keygen` | none | pk, sk | registry `SLH-DSA-SHA2-128f` | Operational, DRBG seeded, entropy declared |
| `pqcore_slhdsa128f_sign` | `Operational::slhdsa128f_sign` | sk, msg, ctx | sig | registry `SLH-DSA-SHA2-128f` | Operational, DRBG seeded |
| `pqcore_slhdsa128f_verify` | `Operational::slhdsa128f_verify` | pk, msg, ctx, sig | none | registry `SLH-DSA-SHA2-128f` | Operational |
| `pqcore_module_random_bytes` | `Operational::random_bytes` | length | random bytes | registry `HMAC_DRBG-SHA256` | Operational, DRBG seeded |
| `pqcore_module_reseed` | `Operational::reseed` | seed material | none | registry `HMAC_DRBG-SHA256` | Operational |
| `pqcore_module_self_test` | `Operational::self_test` | none | CAST count | none (non-approved) | Operational or SelfTesting |
| `pqcore_module_zeroize` | `Operational::zeroize` | none | none | none (non-approved) | Operational |

Non-service entry points: `pqcore_module_create`, `pqcore_module_destroy`,
`pqcore_module_state`, `pqcore_module_policy` (HAL equivalent lives in other
repositories), `pqcore_module_last_error`, and the initialization functions
`pqcore_module_integrity_check`, `pqcore_module_integrity_check_embedded`,
`pqcore_module_instantiate_drbg`, `pqcore_module_finalize`.

## Indicator rule

`indicator = Approved` only when the registry row for the algorithm has
`approval = "approved"` with committed evidence. Every row is currently
`draft`, so every indicator is `NonApproved` (value 1). A service never reports
`Approved` for an unregistered algorithm.

## Output rules

- On error, no output buffer is partially written except where explicitly
  documented (the finalize service writes nothing on failure).
- Zero-length random-byte requests are rejected.
- Input lengths are converted with `usize::try_from` and validated before any
  slice is created.
