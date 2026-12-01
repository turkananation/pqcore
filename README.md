# pqcore

> **WIP / Work in Progress** — Early scaffold. Public API shape and crate layout are in place; core lattice arithmetic and full algorithm implementations are not yet present. Not ready for production use.

**Modular, constant-time post-quantum cryptography for Rust**

`pqcore` is a pure-Rust, `no_std`-friendly suite implementing the NIST post-quantum standards:

| Algorithm | Standard | Crate | Status |
|-----------|----------|-------|--------|
| ML-KEM | FIPS 203 | `pqcore-mlkem` | Scaffold |
| ML-DSA | FIPS 204 | `pqcore-mldsa` | Scaffold |
| SLH-DSA | FIPS 205 | `pqcore-slhdsa` | Scaffold |
| Hybrids | IETF drafts | `pqcore-hybrid` | Scaffold |
| FIPS helpers | FIPS 140-3 | `pqcore-fips` | Scaffold |

## Design goals

- **Super modular** — enable only the algorithms you need via Cargo features.
- **Easy, hard-to-misuse APIs** — typed keys, automatic zeroization, clear ownership.
- **Constant-time operations** — secret-dependent code paths written to resist timing attacks.
- **FIPS 140-3 oriented** — module boundary, self-test hooks, and approved-mode support designed in from day one.
- **`no_std` + `alloc` first-class**.

## Workspace layout

```
pqcore/                 # umbrella crate (re-exports)
pqcore-common/          # traits, errors, secret wrappers, CT helpers
pqcore-mlkem/           # FIPS 203
pqcore-mldsa/           # FIPS 204
pqcore-slhdsa/          # FIPS 205
pqcore-hybrid/          # X25519MLKEM768 etc.
pqcore-fips/            # self-tests, module state machine
```

## Quick start (once implementations land)

```toml
[dependencies]
pqcore = { version = "0.1", features = ["mlkem", "mldsa"] }
```

```rust
use pqcore::prelude::*;
use rand_core::OsRng;

let (pk, sk) = MlKem768::keygen(&mut OsRng)?;
let (ct, ss1) = MlKem768::encapsulate(&pk, &mut OsRng)?;
let ss2 = MlKem768::decapsulate(&sk, &ct);
```

## Current status

This repository is a **scaffold**. The public API surface, crate boundaries, constant-time helpers, zeroization wrappers, and FIPS module skeleton are in place. The core lattice arithmetic, sampling, NTT, and full algorithm implementations are the next work items.

## License

Licensed under either of

- Apache License, Version 2.0
- MIT license

at your option.

## Security

This crate is not yet ready for production use. See the (forthcoming) `SECURITY.md`.
