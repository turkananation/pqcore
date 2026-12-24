# crates.io publishing strategy

This document defines how PQCore Rust crates are published and supported.
It is an engineering/release policy, not a FIPS/CMVP/CC/EUCC certification claim.

## Source of truth

- Workspace metadata: `Cargo.toml` (`[workspace.package]`, `[workspace.dependencies]`)
- Publish order: `scripts/publish-workspace.py` (topological over local deps, skips `publish = false`)
- Release pipeline: `.github/workflows/release.yml` (`v*` tag on `main`, `release` environment approval, `dry_run` default for manual runs)
- Release procedure: `docs/RELEASING.md`

## Versioning and compatibility

- The workspace uses a single version (`workspace.package.version`, currently `0.1.0`) and exact internal pins (`=0.1.0`) for path dependencies.
- During `0.1.x`, treat public APIs as pre-1.0: breaking changes may occur in minor releases, but we avoid them when possible and document them in release notes.
- MSRV/rust-version is declared by workspace metadata (`rust-version` in `Cargo.toml`); CI/release toolchains are the authoritative build inputs.
- `pqcore-ffi` is the stable C ABI surface (ABI v1, versioned as `PQCORE_ABI_VERSION = 1`). C ABI compatibility is governed by `include/pqcore.h` + ABI export checks, not Rust semver alone.

## Crate classes

### 1) FIPS boundary / approved-surface crates (publishable)

These are the core module boundary and its approved-path dependencies:

- `pqcore-types`, `pqcore-ct`, `pqcore-secret`, `pqcore-hash`, `pqcore-math`, `pqcore-drbg`, `pqcore-registry`, `pqcore-abi`
- `pqcore-mlkem`, `pqcore-mldsa`, `pqcore-slhdsa`, `pqcore-lms`, `pqcore-xmss`
- `pqcore-module` (FIPS cryptographic boundary; no non-approved/non-NIST algorithm deps)
- `pqcore-ffi` (C ABI boundary wrapper)
- `pqcore-platform-std`, `pqcore-platform-wasm`, `pqcore-platform-baremetal`, `pqcore-entropy`
- `pqcore-hw-backend` (kernel offload seam; software reference backends; no hardware validation claim)

Support expectation: build/test/ABI checks in CI; security fixes prioritized; no certification claim.

### 2) SIMD / acceleration backend crates (publishable, opt-in)

Lane-structured / SIMD / multi-buffer backends, bit-identical to portable references by differential tests:

- `pqcore-mlkem-simd`, `pqcore-mldsa-simd`, `pqcore-slhdsa-simd`, `pqcore-keccak-simd`, `pqcore-hqc-simd`, `pqcore-hash-simd`, `pqcore-fndsa-simd`, `pqcore-lms-simd`, `pqcore-xmss-simd`

Support expectation: correctness parity with portable reference; no speedup/side-channel claim unless explicitly benchmarked and documented. Intrinsics are isolated behind target-specific code paths with safe fallbacks where implemented.

### 3) Experimental / non-approved algorithm crates (publishable, explicitly experimental)

- `pqcore-fndsa` (FN-DSA / Falcon, draft track) - `crates/algos/experimental/pqcore-fndsa`
- `pqcore-hqc` (HQC) - `crates/algos/experimental/pqcore-hqc`

Support expectation: outside the `pqcore-module` FIPS boundary; may be exposed through `pqcore-ffi` only by explicit owner decision and labeled non-approved/experimental. No NIST approval/certification claim.

### 4) Tooling / internal (not published)

- `xtask` (`publish = false`) - workspace maintenance/gates only.
- `pqcore-ref`, `pqcore-vectors` may be published as developer tooling when metadata/policy allow; treat as support tooling, not the cryptographic boundary.

## Default selection (what consumers get by default)

- Algorithm crates default to the **portable reference kernel** (`Portable*Kernel`) and safe Rust paths.
- SIMD crates are **opt-in**: depend on `pqcore-*-simd` and pass `Simd*Kernel` to `*_with_kernel(...)` APIs (or equivalent backend constructors).
- Hardware backends are **opt-in**: use `pqcore-hw-backend` kernel adapters (e.g. `SlhDsaHwKernel`, `MlDsaHwKernel`, `HqcHwKernel`, FN-DSA/LMS/XMSS/Keccak/NTT/ML-KEM equivalents) with a `KernelAccelerator`/backend implementation. `Plain` representation only; `Masked` is reserved and rejected.
- `pqcore-module` remains the FIPS boundary and does not depend on experimental algorithm crates. `pqcore-ffi` may expose experimental exports only when explicitly authorized.

## Publishing checklist (per release)

1. Bump `workspace.package.version` and every `=X.Y.Z` internal dependency pin in `Cargo.toml`; update lockfiles as needed.
2. Ensure `scripts/check-registry.py` / `cargo xtask registry-check` (or repo equivalent) passes and generated files are fresh.
3. `cargo fmt --all -- --check`, workspace checks/tests per CI policy, and ABI/header/export checks.
4. `python3 scripts/publish-workspace.py --dry-run --allow-dirty` (or clean tree) to confirm packaging.
5. Merge to `main` with CI green, tag `vX.Y.Z` on `main`, approve `release` environment.
6. `publish-workspace.py` publishes in dependency order; it waits for sparse-index visibility.

## crates.io README / docs.rs

- Each publishable crate should keep `description`, `repository`, `homepage`, `documentation`, `keywords`, `categories`, and `readme` (where present) accurate.
- `docs.rs` builds should work with default features; feature-gated items must be documented (`doc_cfg` where used).
- Experimental crates must state "experimental / non-approved / not FIPS validated" in crate docs.

## Binary / non-crates.io distribution

Not all consumers use crates.io. Official non-crates.io integration paths:

- C ABI artifacts from release/CI: `libpqcore_ffi.a`/shared library + `include/pqcore.h` (see `packaging/` and release workflow).
- Platform packaging: `packaging/cmake`, `packaging/pkgconfig`, `packaging/android`, `packaging/ios`, `packaging/wasm`, `packaging/baremetal`, `packaging/windows|linux|macos`.
- Verification/tooling artifacts: conformance/interoperability reports and SBOMs produced by CI workflows.

## Support / security contact

- Security reporting: see `SECURITY.md`.
- Do not claim validation/certification status beyond what evidence files support.
