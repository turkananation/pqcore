# Zeroization audit (PQC-FIPS-010)

Status: **code and test audit, not a formal proof.** This document records how
secret-bearing state is cleared in the cryptographic boundary, what evidence
supports each claim, and which residual risks remain.

## Mechanisms

1. `pqcore_secret::SecretBytes<N>` zeroizes with volatile writes on explicit
   `zeroize`, on drop, and therefore on every error path that drops it.
2. `zeroize_volatile{,_u16,_u32,_u64,_i32}` performs volatile writes followed
   by a `SeqCst` compiler fence, so the optimizer cannot elide them.
3. Hash and DRBG objects hold their state in fixed-size fields and zeroize in
   `Drop` or an explicit `zeroize` called from `Drop`.
4. Working buffers in algorithm engines are held in RAII scrub wrappers
   (`ScrubBytes`, `ScrubPoly`, `ScrubPolys` in ML-DSA; work-struct `Drop`
   implementations in ML-KEM) so every normal and early-`?` exit path clears
   them, including rejection-loop attempts and packing temporaries.
5. Output-buffer services clear the caller's output slice on failure:
   DRBG generation, SHAKE service squeeze failures, entropy conditioning and
   adapters, QRNG reads, the module random-byte service, and ML-DSA signing
   (including partial signature output before an error is returned).

## Audit by crate

| Crate | Secret-bearing state | Cleared by | Evidence |
| --- | --- | --- | --- |
| `pqcore-secret` | `SecretBytes<N>` | Drop and explicit zeroize | `tests/secret.rs::zeroize_clears_every_byte`, Miri |
| `pqcore-hash` | Keccak sponge state | `Drop` | `tests/keccak.rs`, Miri |
| `pqcore-hash` | Keccak theta/rho-pi/chi scratch | Volatile zeroize after the last round | `tests/keccak.rs`, Miri |
| `pqcore-hash` | SHA-256/512 schedule and working words | Volatile zeroize at the end of each compression | `tests/sha2_hmac.rs`, Miri |
| `pqcore-hash` | HMAC pads and intermediate tags | `SecretBytes` / volatile zeroize | `tests/sha2_hmac.rs`, Miri |
| `pqcore-drbg` | `K`, `V`, seed, HMAC input and tag | `SecretBytes` plus volatile zeroize | `tests/drbg.rs`, Miri |
| `pqcore-module` | DRBG seed, nonce, and random-byte service output on failure | Volatile zeroize after instantiation/reseed and on `random_bytes` error | `tests/lifecycle.rs`, module tests |
| `pqcore-module` | DRBG state on failure, zeroize service, and drop | `HmacDrbg::zeroize` | `tests/lifecycle.rs` |
| `pqcore-mlkem` | Keygen, encrypt, decrypt, and decaps work structs | Work-struct `zeroize` plus `Drop` on every exit path | `tests/kem.rs`, `tests/validation.rs`, Miri |
| `pqcore-mlkem` | PRF byte stream, G/H/KDF digests, stored-key hash | Volatile zeroize | `tests/kem.rs`, Miri |
| `pqcore-mldsa` | Expanded seed, `rho'`, `key`, `tr`, `mu`, decoded `s1`/`s2`/`t0`, NTT copies, rejection-attempt scratch (`y`, `w`, `z`, `w0`, `ct0`, hints), packed/sampler temporaries, callers' seed/rnd/hash digest, and failed-signature buffer | RAII `ScrubBytes`/`ScrubPoly`/`ScrubPolys` and explicit volatile scrubs on public entry points | `tests/kat.rs`, `tests/metadata.rs`, Miri rounding/sampling/packing subset |
| `pqcore-secret` | Volatile word helpers for 16/32/64-bit buffers and signed polynomial coefficients | Volatile writes plus compiler fence; unit-tested | `tests/secret.rs` |
| `pqcore-drbg` | Failed generation output slice | Volatile zeroize on `generate` error | `tests/drbg.rs` |
| `pqcore-entropy` | Raw conditioning chunks and failed conditioning/checked/mobile/Windows output slices | Volatile zeroize per chunk and on error | `tests/checked.rs`, `tests/qrng.rs`, Miri |
| `pqcore-entropy` | SHAKE256 conditioning state | `Drop` | `tests/health.rs`, Miri |
| `pqcore-mlkem-simd` | None owned; operates in place on caller buffers | Caller contract | `tests/differential.rs` |
| `pqcore-slhdsa-simd` | None owned; operates in place on caller buffers | Caller contract | `tests/differential.rs` |
| `pqcore-fndsa` | Signing/FFT fixed-point scratch, sampler state, decoded secret-key polynomials, and secret-key buffers | `SecretBytes`, volatile `wipe`/`zeroize_volatile` on normal and error exits | `tests/kat.rs`, `tests/api.rs`, ctgrind `fndsa-kernel`/`fndsa-hash` |
| `pqcore-lms` | LM-OTS chain values, digests, tree nodes, and state authentication material | Volatile `zeroize_volatile` | `tests/`, fuzz `lms_verify`/`hss_verify` |
| `pqcore-xmss` | WOTS+ chain values, L-tree/tree nodes, and state authentication material | Volatile `zeroize_volatile` | `tests/`, fuzz `xmss_verify`/`xmssmt_verify` |

## Deliberately not treated as secret

- Encapsulation keys, ciphertexts, shared hashes of public keys, and the
  `rho` seed derived during key generation become public outputs. Buffers that
  hold only those values are not zeroized.
- ML-DSA verification handles public keys, messages, and signatures only;
  its decoded polynomials, hint, `c_tilde`, matrix, and `mu` copies are not
  scrubbed.
- ML-DSA signing keeps the public `rho` seed and the matrix expanded from it
  outside the scrub wrappers. The signature output is public on success and is
  scrubbed only when signing fails before returning it.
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
