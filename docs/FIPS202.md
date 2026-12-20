# FIPS 202 plan: Keccak-f[1600], SHA-3, and SHAKE

Status: **implementation and evidence plan, not a validation claim.** The
owned `pqcore-hash` crate is inside the cryptographic boundary and is
`no_std`, allocation-free, and `forbid(unsafe_code)`. This document defines
what "complete FIPS 202 coverage" means for PQCore before the hash layer is
used by ML-KEM, DRBG conditioning, and future module self-tests.

## Scope

FIPS 202 defines four layers, all owned in this repository:

1. **Keccak-f[1600]** permutation: 24 rounds of theta, rho, pi, chi, and iota
   over 25 little-endian 64-bit lanes.
2. **Sponge construction**: absorb, byte-aligned domain separation and
   `pad10*1` padding, and arbitrarily long squeezing.
3. **SHA-3 fixed-output hashes**: `SHA3-224`, `SHA3-256`, `SHA3-384`, and
   `SHA3-512` (rates 144, 136, 104, and 72 bytes; suffix `01`).
4. **SHAKE extendable-output functions**: `SHAKE128` (rate 168 bytes) and
   `SHAKE256` (rate 136 bytes), suffix `1111`, with incremental output.

cSHAKE, KMAC, TupleHash, and ParallelHash are defined by SP 800-185, not FIPS
202. They are out of scope unless a later module service needs them; they
would be planned as a separate layer using the same sponge.

## Current implementation and evidence

`crates/core/pqcore-hash` now provides:

- `keccak_f1600` and a `KeccakSponge` with absorb/finalize/squeeze;
- bit-oriented `BitSponge` with `absorb_bits`, `finalize`, and
  `squeeze_bits` for non-byte-aligned FIPS 202 messages and outputs;
- `Sha3_224`, `Sha3_256`, `Sha3_384`, `Sha3_512`, `Shake128`, and `Shake256`;
- incremental SHAKE output through `ShakeReader::squeeze`;
- volatile zeroization of sponge state and HMAC pad/intermediate buffers via
  `pqcore-secret`;
- black-box tests in `crates/core/pqcore-hash/tests/` (no test code in `src/`);
- bounded Kani proofs in `crates/core/pqcore-hash/kani/proofs.rs`, verified
  with Kani 0.68.0;
- a host-only `pqcore-vectors` runner over the checked-in corpus in
  `testdata/fips202/`;
- module CASTs for all six FIPS 202 variants exposed through `Operational`.

The corpus contains `all_examples.json` (36 NIST examples, including 24
non-byte-aligned messages), `byte_aligned_vectors.json` (12 records), and
`shake_truncation.json` (9 empty-message SHAKE128 outputs with bit lengths
4088..4096). The harness validates and executes all 57 records: 36 examples
through the bit-level/byte-level APIs, 12 byte-aligned vectors, and 9 truncation
vectors, cross-checking each against an independent oracle.

Remaining gaps:

- no CAVP/ACVP session or certificate accompanies the corpus;
- no dynamic timing proof for the permutation; the informational Welch t
  harness reports one SHA3-256 scenario only, and control flow is
  data-independent by construction;
- cSHAKE, KMAC, TupleHash, and ParallelHash remain out of scope.

## Target API and invariants

Keep the existing public names stable while adding the missing surface:

- `KeccakSponge::new(rate, domain) -> Result<Self>` retains validation:
  rate is a nonzero multiple of 8 and at most 200 bytes; absorb after
  finalize and squeeze before finalize return typed `invalid_state` errors.
- Document that generic sponge rates are caller responsibility for capacity;
  expose named constants/constructors for the FIPS 202 parameter sets.
- Add `Sha3_224` and `Sha3_384` with `update(&[u8])` and
  `digest() -> Result<[u8; N]>`, implementing the `Hash` trait with exact
  output-length enforcement for all four SHA-3 variants.
- Provide incremental XOF output for SHAKE without forcing raw-sponge use:
  absorbing/finalization produces a squeezable state whose `squeeze(&mut [u8])`
  can be called repeatedly and whose outputs concatenate to the one-shot
  output. Keep a convenience one-shot `Xof` implementation.
- Enforce byte-aligned FIPS 202 padding exactly: domain byte at the current
  position, `0x80` at `rate - 1` (both XORed into the same byte when
  `position == rate - 1`), then permute. Test lengths around every rate
  boundary.
- All lane/buffer access remains bounds-checked or iterator-based with typed
  errors and no panics, indexing, unchecked arithmetic, `as` casts, or
  allocation.
- Zeroize sponge state and temporary key/pad buffers through the owned
  `pqcore-secret` volatile-zeroization primitive. Add a `scrub`/drop contract
  for the sponge and close the SSP-5 HMAC-pad residual risk where feasible.

## Test architecture

Tests live outside production modules per `docs/TESTING.md`:

1. `crates/core/pqcore-hash/tests/keccak.rs`: permutation properties,
   known-answer permutation checks, padding edge cases, state ordering and
   error ordering; no `#[cfg(test)]` in `src/`.
2. `crates/core/pqcore-hash/tests/sha3_shake.rs`: all six FIPS 202 functions,
   one-shot vs chunked absorb, one-shot vs incremental squeeze, trailing-byte
   and rate-boundary cases, empty and multi-block inputs.
3. `crates/tools/pqcore-vectors/`: host-only runner loading checked-in NIST
   CAVP SHA-3/SHAKE and ACVP SHA3/SHAKE vector files from `testdata/fips202/`
   with SHA-256 provenance and strict field/record validation. No network
   access during tests.
4. Differential cross-check (host-only, not in the shipped boundary): compare
   outputs against an independent oracle (Python `hashlib`/OpenSSL) for random
   lengths and chunk schedules; record how generated checks are reproducible.
5. `crates/core/pqcore-hash/kani/`: bounded proofs for rate/position bounds,
   padding index safety, and squeeze position invariants.
6. Negative/API tests: invalid rates, double finalize, absorb after finalize,
   squeeze before finalize, zero-length output behavior, and exact `Hash`
   output-length rejection.

No dynamic constant-time claim is made for the permutation itself; Keccak is
data-independent in its control flow, and secret handling is addressed by
zeroization and the broader side-channel plan rather than unit tests.

## Module self-test and FIPS 140-3 alignment

The module's provisional CAST table must cover every FIPS 202 variant actually
exposed through `Operational` services, including SHA3-256/SHAKE128 today and
SHA3-512/SHAKE256/HMAC-SHA256 usage in the DRBG path. Expected values are
generated independently (not copied from the implementation) and checked in
under `crates/module/pqcore-module` tests/test data as appropriate. A CAST
failure latches `Error` and zeroizes module secrets as with other CASTs.

This plan aligns with the intent of FIPS 202 and FIPS 140-3 self-test and
zeroization practices. It is not evidence of validation, certification, or
CAVP/ACVP status, and registry rows remain `draft` until external evidence is
committed.
