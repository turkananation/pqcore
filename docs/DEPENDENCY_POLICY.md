# Dependency policy

## Cryptographic boundary

The boundary is `pqcore-module` plus every internal crate it depends on:
`pqcore-types`, `pqcore-ct`, `pqcore-secret`, `pqcore-hash`, `pqcore-drbg`,
`pqcore-registry`, and, once registered, approved algorithm crates.

Rules:

- **No third-party crate inside the boundary in v1** (PQC-BLD-002). Every
  dependency inside the boundary is owned code and would otherwise need
  laboratory review.
- The boundary never depends on `std`, `alloc`, platform crates, `ffi`,
  `tools`, or any experimental crate.
- `pqcore-ref` never depends on an optimized implementation.
- Experimental crates are never reachable from `pqcore-module`.

## Allowed workspace edges

| Crate | May depend on |
| --- | --- |
| pqcore-types | none |
| pqcore-ct | types |
| pqcore-secret | types, ct |
| pqcore-hash | types, ct |
| pqcore-math | types, ct |
| pqcore-drbg | types, ct, secret, hash |
| pqcore-registry | types |
| pqcore-mlkem, pqcore-mldsa | types, ct, secret, hash, math |
| pqcore-slhdsa | types, ct, secret, hash |
| pqcore-lms, pqcore-xmss | types, ct, secret, hash |
| pqcore-module | types, ct, secret, hash, drbg, registry, mlkem, mldsa, slhdsa, lms, xmss |
| experimental algorithm crates | types, ct, secret, hash, math |
| pqcore-platform-* | types, secret, drbg, module |
| pqcore-entropy | types, hash, secret |
| pqcore-hw-backend | types, math, mldsa, slhdsa |
| pqcore-mlkem-simd | types, math |
| pqcore-mldsa-simd | types, mldsa |
| pqcore-slhdsa-simd | types, slhdsa |
| pqcore-ffi | types, module |
| pqcore-ref | types (and std), deliberately nothing else |
| pqcore-vectors | everything (host only) |

`cargo xtask deps` checks the entries declared in each crate manifest.

## Host-only third-party crates

Outside the boundary, third-party crates are permitted with exact pins and a
record in `docs/DEPENDENCIES.md`. They are used for tooling and independent
oracles, never linked into the boundary:

| Crate | Version | Used by | Purpose |
| --- | --- | --- | --- |
| toml | 1.2.3 | xtask | Registry parsing and generation |
| serde_json | 1.0.157 | xtask, pqcore-vectors | SBOM generation, KAT file loading |
| hex | 0.4.3 | pqcore-vectors | Vector decoding |
| sha2 | 0.11.3 | pqcore-vectors | Independent SHA-256 oracle |
| sha3 | 0.12.0 | pqcore-vectors | Independent SHA3-256 oracle |
| libfuzzer-sys | 0.4.13 | verification/fuzz | Fuzz targets |

## Version and supply-chain rules

- Toolchain pinned in `rust-toolchain.toml`; `Cargo.lock` committed.
- Exact versions (`=x.y.z`) for third-party crates.
- Licenses limited to Apache-2.0, MIT, BSD-3-Clause, Unicode-3.0, and Zlib by
  `deny.toml`.
- Unknown registries and git sources are denied.
- Any boundary exception requires an ADR and a laboratory-impact note.
