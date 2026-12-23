# Security Policy (draft)

Status: **draft, not validated.** Module `pqcore-module` 0.1.0, C ABI 1.
This document is a scaffold for a future FIPS 140-3 submission. It is not a
validated Security Policy, and no certificate exists for this module.

## 1. Module description

`pqcore-module` is a software cryptographic module written in Rust. Its
cryptographic boundary is the `pqcore-module` crate and the internal crates it
depends on: `pqcore-types`, `pqcore-ct`, `pqcore-secret`, `pqcore-hash`,
`pqcore-drbg`, and `pqcore-registry`. No third-party crate is inside the
boundary.

The module is `no_std`, allocation-free, and exposes one stable public API. It
does not re-export internal crates (PQC-FIPS-014).

## 2. Roles

| Role | Responsibilities |
| --- | --- |
| Cryptographic Officer | Runs integrity check and self-tests, instantiates/reseeds the DRBG, zeroizes state, reads errors |
| User | Calls approved-mode services |

Operator authentication is **not implemented** in this draft. That is an open
gap for validation.

## 3. Approved mode

Approved mode is **not available yet**. Every registry row is `draft` because
no CAVP/ACVP evidence is committed, so every service returns the
`NonApproved` indicator even when it uses a NIST-standard algorithm. When
evidence exists, the registry row changes to `approved`, and the service
indicator follows the registry automatically.

Non-approved algorithms (FN-DSA, HQC) live in experimental crates outside the
boundary and are unreachable from module services.

## 4. Services

See `docs/fips/services.md`. The module exposes SHA-224/256/384/512,
SHA-512/224, SHA-512/256, SHA3-224/256/384/512, SHAKE128/256, HMAC-SHA256,
DRBG output, DRBG reseed, ML-KEM-512/768/1024 key generation, encapsulation,
and decapsulation, ML-DSA-44/65/87 key generation, signing, and verification,
SLH-DSA-SHA2-128f key generation, signing, and verification, on-demand
self-test, and zeroization. Every service returns a
`NonApproved` indicator because all registry rows are `draft`.

## 5. SSPs and zeroization

See `docs/fips/ssp.md`. DRBG key/value state is held in `SecretBytes`, which
zeroizes with volatile writes on drop, on explicit service, and on error.
Seed material is zeroized after use. Hash sponge state, HMAC pads, SHA-2
state, and ML-KEM working polynomials are zeroized through the owned volatile
primitives on their exit paths; a complete module-wide audit remains open.

## 6. Self-tests

See `docs/fips/self-tests.md`. The software integrity test runs before any
service, followed by 21 CASTs: the SHA-2 family (SHA-224/256/384/512,
SHA-512/224, SHA-512/256), SHA3-224/256/384/512, SHAKE128/256, HMAC-SHA256,
HMAC_DRBG, ML-KEM-512/768/1024, ML-DSA-44/65/87, and SLH-DSA-SHA2-128f. Any failure
latches the error state and zeroizes the DRBG. Pairwise consistency tests for
ML-KEM key generation are not implemented (open gap).

## 7. Operational environments

| Adapter | Environment | Status |
| --- | --- | --- |
| `pqcore-platform-std` | Unix-like host with OS entropy and file-backed integrity region | Built and unit-tested locally |
| `pqcore-platform-wasm` | wasm32 host with host-supplied entropy and image | Provided; not tested on wasm |
| `pqcore-platform-baremetal` | Board with firmware-supplied entropy and mapped image | Provided; not tested on hardware |
| `pqcore-entropy` | Health-tested/conditioned sources over QRNG transport, generic TRNG, Android/iOS/Windows CSPRNG callbacks, and mixed sources | Mock-tested; no physical source or device |
| `pqcore-platform-std` on Windows | Windows CNG `BCryptGenRandom` through `WindowsCsprng` | Inventoried platform-boundary FFI; compile-checked for x86_64-pc-windows-msvc, executed by Windows CI |

Each environment needs its own assessment. Only the local x86_64 Linux
environment is exercised in this repository; aarch64 is cross-checked only.

## 8. Physical security

The module is software-only. Physical security mechanisms are **not
implemented**; environments requiring them must supply them outside the
module.

## 9. Mitigation of other attacks

Constant-time discipline is best effort across compilers and targets. Secret
types do not implement `Eq`, `Ord`, `Index`, or content-revealing `Debug`.
Variable-time operations are inventoried in
`verification/ct/VARIABLE-TIME.md`. No physical side-channel resistance is
claimed.

## 10. Claim boundary

The module is **designed to be submitted** for FIPS 140-3 validation. It is not
validated, certified, or compliant, and "FIPS ready" is not claimed.
