# Dependencies

## Boundary (owned code only)

| Crate | Purpose |
| --- | --- |
| pqcore-types | Shared IDs, traits, errors, service indicator |
| pqcore-ct | Constant-time masks and comparisons |
| pqcore-secret | Volatile zeroization and secret containers |
| pqcore-hash | SHA-2, SHA-3, SHAKE, HMAC |
| pqcore-drbg | HMAC_DRBG (SHA-256) |
| pqcore-registry | Generated algorithm tables |
| pqcore-module | Lifecycle, integrity, self-tests, services |

No third-party crate is inside the boundary.

## Workspace crates

| Crate | Depends on |
| --- | --- |
| pqcore-types | none |
| pqcore-ct | none (workspace edge to types allowed but unused) |
| pqcore-secret | pqcore-ct |
| pqcore-hash | pqcore-types, pqcore-ct, pqcore-secret |
| pqcore-math | pqcore-types, pqcore-ct |
| pqcore-drbg | pqcore-types, pqcore-ct, pqcore-hash, pqcore-secret |
| pqcore-registry | pqcore-types |
| pqcore-abi | none |
| pqcore-module | pqcore-types, pqcore-ct, pqcore-secret, pqcore-hash, pqcore-drbg, pqcore-registry, pqcore-mlkem, pqcore-mldsa |
| pqcore-mlkem | pqcore-types, pqcore-ct, pqcore-secret, pqcore-hash, pqcore-math |
| pqcore-mldsa | pqcore-types, pqcore-ct, pqcore-hash, pqcore-secret |
| pqcore-slhdsa | pqcore-types, pqcore-ct, pqcore-hash, pqcore-secret |
| pqcore-lms | pqcore-types, pqcore-ct, pqcore-hash, pqcore-secret, pqcore-abi |
| pqcore-xmss | pqcore-types, pqcore-ct, pqcore-hash, pqcore-secret, pqcore-abi |
| pqcore-fndsa | pqcore-types, pqcore-ct, pqcore-hash, pqcore-secret |
| pqcore-hqc | pqcore-types, pqcore-ct, pqcore-hash, pqcore-secret |
| pqcore-platform-std | pqcore-types, pqcore-drbg, pqcore-module, pqcore-entropy |
| pqcore-platform-wasm, pqcore-platform-baremetal | pqcore-types, pqcore-drbg, pqcore-module |
| pqcore-entropy | pqcore-types, pqcore-hash, pqcore-secret, pqcore-module |
| pqcore-hw-backend | pqcore-types, pqcore-hash, pqcore-math, pqcore-secret, pqcore-mlkem, pqcore-mldsa, pqcore-slhdsa, pqcore-hqc, pqcore-fndsa, pqcore-lms, pqcore-xmss |
| pqcore-mlkem-simd | pqcore-types, pqcore-math, pqcore-mlkem |
| pqcore-mldsa-simd | pqcore-types, pqcore-mldsa |
| pqcore-slhdsa-simd | pqcore-types, pqcore-secret, pqcore-slhdsa |
| pqcore-hqc-simd | pqcore-types, pqcore-secret, pqcore-hqc |
| pqcore-fndsa-simd | pqcore-types, pqcore-fndsa |
| pqcore-lms-simd | pqcore-types, pqcore-lms |
| pqcore-xmss-simd | pqcore-types, pqcore-xmss |
| pqcore-keccak-simd | pqcore-types, pqcore-hash, pqcore-secret |
| pqcore-ffi | pqcore-types, pqcore-abi, pqcore-module, pqcore-entropy, pqcore-secret |
| pqcore-ref | none |
| pqcore-vectors | pqcore-types, pqcore-hash, pqcore-ref, pqcore-math, pqcore-mlkem, pqcore-mldsa, pqcore-slhdsa, pqcore-secret |

## Host-only third-party crates

| Crate | Version | Used by | Purpose | License |
| --- | --- | --- | --- | --- |
| toml | 1.2.3 | xtask | Registry parsing | MIT OR Apache-2.0 |
| serde_json | 1.0.157 | xtask | SBOM generation from `cargo metadata` | MIT OR Apache-2.0 |
| serde_json | 1.0.157 | pqcore-vectors | KAT loading | MIT OR Apache-2.0 |
| hex | 0.4.3 | pqcore-vectors | Vector decoding | MIT OR Apache-2.0 |
| sha2 | 0.11.3 | pqcore-vectors | Differential oracle | MIT OR Apache-2.0 |
| sha3 | 0.12.0 | pqcore-vectors | Differential oracle | MIT OR Apache-2.0 |
| libfuzzer-sys | 0.4.13 | verification/fuzz | Fuzz runtime | (MIT OR Apache-2.0) AND NCSA |

These crates are never linked into the boundary. `cargo-deny` checks their
advisories, licenses, and sources.

## Toolchain

Rust 1.100.0 (pinned), rustfmt, clippy, `riscv32imac-unknown-none-elf`. Kani
0.68.0 and cbindgen 0.29.4 are installed by scripts for verification.
