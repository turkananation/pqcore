# Zeroization audit (PQC-FIPS-010)

Status: **code and test audit, not a formal proof.** This document records how
secret-bearing state is cleared in the cryptographic boundary, what evidence
supports each claim, and which residual risks remain.

## Mechanisms

1. `pqcore_secret::SecretBytes<N>` zeroizes with volatile writes on explicit
   `zeroize`, on drop, and therefore on every error path that drops it.
2. `zeroize_volatile{,_u16,_u32,_u64}` performs volatile writes followed by a
   `SeqCst` compiler fence, so the optimizer cannot elide them.
3. Hash and DRBG objects hold their state in fixed-size fields and zeroize in
   `Drop` or an explicit `zeroize` called from `Drop`.
4. Working buffers in algorithm engines are grouped into work structs with a
   `zeroize` method invoked on every exit path, including error returns.

## Audit by crate

| Crate | Secret-bearing state | Cleared by | Evidence |
| --- | --- | --- | --- |
| `pqcore-secret` | `SecretBytes<N>` | Drop and explicit zeroize | `tests/secret.rs::zeroize_clears_every_byte`, Miri |
| `pqcore-hash` | Keccak sponge state | `Drop` | `tests/keccak.rs`, Miri |
| `pqcore-hash` | Keccak theta/rho-pi/chi scratch | Volatile zeroize after the last round | `tests/keccak.rs`, Miri |
| `pqcore-hash` | SHA-256/512 schedule and working words | Volatile zeroize at the end of each compression | `tests/sha2_hmac.rs`, Miri |
| `pqcore-hash` | HMAC pads and intermediate tags | `SecretBytes` / volatile zeroize | `tests/sha2_hmac.rs`, Miri |
| `pqcore-drbg` | `K`, `V`, seed, HMAC input and tag | `SecretBytes` plus volatile zeroize | `tests/drbg.rs`, Miri |
| `pqcore-module` | DRBG seed and nonce | Volatile zeroize after instantiation | `tests/lifecycle.rs`, module tests |
| `pqcore-module` | DRBG state on failure, zeroize service, and drop | `HmacDrbg::zeroize` | `tests/lifecycle.rs` |
| `pqcore-mlkem` | Keygen, encrypt, decrypt, and decaps work structs | `zeroize` on every exit path | `tests/kem.rs`, `tests/validation.rs`, Miri |
| `pqcore-mlkem` | PRF byte stream, G/H/KDF digests, stored-key hash | Volatile zeroize | `tests/kem.rs`, Miri |
| `pqcore-mldsa` | Expanded seed, `key`, `tr`, `mu`, `rho'`, decoded `s1`/`s2`/`t0`, and NTT copies | Volatile zeroize on completed keygen/sign and rejected-attempt exits; `SecretBytes` at the typed API | `tests/kat.rs`, `tests/metadata.rs`, Miri rounding/sampling/packing subset |
| `pqcore-entropy` | Raw conditioning chunks | Volatile zeroize per chunk | `tests/checked.rs`, Miri |
| `pqcore-entropy` | SHAKE256 conditioning state | `Drop` | `tests/health.rs`, Miri |
| `pqcore-mlkem-simd` | None owned; operates in place on caller buffers | Caller contract | `tests/differential.rs` |

## Deliberately not treated as secret

- Encapsulation keys, ciphertexts, shared hashes of public keys, and the
  `rho` seed derived during key generation become public outputs. Buffers that
  hold only those values are not zeroized.
- Registry metadata, service indicators, and error details contain no secret
  material; errors never carry secret bytes.

## Residual risks

- Volatile zeroization clears the bytes it is given; it cannot clear register
  copies, compiler spill slots, caches, or memory managed by the operating
  system, hardware RNG, or debugger.
- References returned by `SecretBytes::as_secret_slice` can be copied into
  non-zeroizing storage by callers. Every call site is reviewed, but the type
  system cannot prevent a future one.
- Heap allocators are not used in the boundary, which removes one class of
  copies, but host test code may still copy secrets.
- Fault injection, cold-boot, and physical-memory attacks are out of scope.
- No dynamic tool currently proves that every stack copy is overwritten. The
  audit is based on source review, Miri (UB), ctgrind (secret-dependent
  branches), and unit tests of the containers.

## Reproducing the evidence

```bash
cargo test -p pqcore-secret -p pqcore-hash -p pqcore-drbg -p pqcore-mlkem -p pqcore-module
scripts/check-miri.sh
scripts/check-ctgrind.sh
```

Nothing in this document is a FIPS 140-3 validation claim.
