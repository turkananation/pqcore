# Developer integration guide

This guide explains how to integrate PQCore from Rust (crates.io/workspace), C/C++, and platform packaging artifacts.
It is an engineering guide, not a FIPS/CMVP/CC/EUCC certification claim.

## Pick the right integration layer

| Need | Use | Notes |
| --- | --- | --- |
| Rust app using PQCore module lifecycle | `pqcore-module` | FIPS boundary; approved-path services only. |
| Raw algorithm primitive in Rust | `pqcore-mlkem` / `pqcore-mldsa` / `pqcore-slhdsa` / `pqcore-lms` / `pqcore-xmss` | Use deterministic/trait APIs; handle secrets/errors carefully. |
| Experimental/non-approved algorithm in Rust | `pqcore-fndsa` / `pqcore-hqc` | Outside module FIPS boundary; explicit experimental/non-approved. |
| C/C++ integration | `pqcore-ffi` + `include/pqcore.h` | Stable ABI v1 handle/buffer/error model. |
| SIMD/multi-buffer acceleration | `pqcore-*-simd` crates | Opt-in; pass `Simd*Kernel` to `*_with_kernel` APIs. |
| Hardware kernel offload | `pqcore-hw-backend` | Opt-in; implement accelerator interface; `Plain` only. |

## Rust (crates.io / Cargo)

### 1) Add dependencies

For module-boundary usage:

```toml
[dependencies]
pqcore-module = "=0.1.0"
```

For direct algorithm usage:

```toml
[dependencies]
pqcore-mlkem = "=0.1.0"
pqcore-mldsa = "=0.1.0"
pqcore-slhdsa = "=0.1.0"
pqcore-lms = "=0.1.0"
pqcore-xmss = "=0.1.0"
# Experimental (non-approved):
pqcore-fndsa = "=0.1.0"
pqcore-hqc = "=0.1.0"
```

For optional acceleration backends:

```toml
[dependencies]
pqcore-slhdsa = "=0.1.0"
pqcore-slhdsa-simd = "=0.1.0"
pqcore-hw-backend = "=0.1.0"
```

Use the workspace release version published on crates.io. Inside this repo, versions are pinned as `=0.1.0`.

### 2) Default behavior

- Portable reference kernels are the default (`Portable*Kernel` / default API paths).
- SIMD and hardware backends are opt-in and selected explicitly.
- No implicit CPU-feature dispatch is performed unless a crate documents it; prefer explicit selection.

### 3) SLH-DSA example (portable default)

```rust
use pqcore_slhdsa::{SlhDsaSha2_128f, SlhDsaSha2_128fSignature};

# fn demo() -> pqcore_types::Result<()> {
let xi = [0u8; 48]; // obtain from approved entropy source in real use
let (pk, sk) = SlhDsaSha2_128f::keygen_derand(&xi)?;
let mut sig = SlhDsaSha2_128fSignature::zeroed();
SlhDsaSha2_128f::sign_deterministic(&sk, b"msg", b"ctx", &mut sig)?;
SlhDsaSha2_128f::verify(&pk, b"msg", b"ctx", &sig)?;
# Ok(()) }
```

### 4) SLH-DSA with SIMD kernel (opt-in)

```rust
use pqcore_slhdsa::{SlhDsaSha2_128f, SlhDsaSha2_128fSignature};
use pqcore_slhdsa_simd::SimdSlhDsaKernel;

# fn demo() -> pqcore_types::Result<()> {
let xi = [0u8; 48];
let kernel = SimdSlhDsaKernel::new();
let (pk, sk) = SlhDsaSha2_128f::keygen_derand_with_kernel(&kernel, &xi)?;
let mut sig = SlhDsaSha2_128fSignature::zeroed();
SlhDsaSha2_128f::sign_deterministic_with_kernel(&kernel, &sk, b"msg", b"ctx", &mut sig)?;
SlhDsaSha2_128f::verify_with_kernel(&kernel, &pk, b"msg", b"ctx", &sig)?;
# Ok(()) }
```

### 5) Hardware backend (opt-in)

`pqcore-hw-backend` defines kernel accelerator traits and hardware-backed kernel adapters. Implement the accelerator interface for your datapath/transport and pass it to the hardware kernel:

```rust
// Conceptual shape (actual trait names per module):
// - implement KernelAccelerator / per-algo accelerator trait
// - construct e.g. SlhDsaHwKernel::new(accel)
// - pass to *_with_kernel(...)
```

Rules:
- `Plain` representation is supported; masked representation is reserved and rejected.
- Do not claim hardware validation/silicon certification unless backed by evidence.
- Keep differential tests against portable/reference backends in CI.

### 6) HashSLH-DSA pre-hash policy

`hash_sign`/`hash_verify` enforce FIPS 205 pre-hash strength at the HashSLH-DSA boundary (category must match digest strength). The explicit `*_allow_weak_prehash` variants are for NIST ACVP vector conformance only; do not use them in production.

## C / C++ (ABI)

### Artifacts

- Header: `include/pqcore.h`
- Libraries: `libpqcore_ffi.a` (static), platform shared library (`cdylib`/`.so`/`.dylib`/`.dll`) from release/packaging builds.
- ABI export lists: `crates/ffi/pqcore-ffi/pqcore.{def,map,symbols}`

### Build locally

```bash
cargo build -p pqcore-ffi --release --locked
# artifacts under target/release/
```

### C usage model

- Create module handle (`pqcore_module_create` / config as exported).
- Call services with caller-owned buffers (`pqcore_buffer_t` / `pqcore_const_buffer_t`).
- Check `pqcore_status_t` / `PqcoreError`; zeroize secret material on your side when appropriate.
- Destroy handle (`pqcore_module_destroy`).

See `include/pqcore.h` for the authoritative signatures.

## Platform packaging / binary distribution

Use the packaging assets when not consuming Rust crates directly:

- `packaging/cmake` - CMake integration.
- `packaging/pkgconfig` - pkg-config metadata.
- `packaging/android` - Android/JNI packaging.
- `packaging/ios` - Swift/XCFramework packaging.
- `packaging/wasm` - WASM packaging.
- `packaging/baremetal` - bare-metal integration.
- `packaging/linux`, `packaging/macos`, `packaging/windows` - OS packaging.

The release workflow assembles module/FFI artifacts (`pqcore-module-cmvp`) and packaged crate inputs.

## Adding a new algorithm or backend (developer workflow)

### New algorithm crate

1. Add crate under `crates/algos/` (or `crates/algos/experimental/` for non-approved).
2. Implement `no_std` + no-panicking/typed-error discipline consistent with workspace lints.
3. Add KAT/ACVP/differential/property tests and vectors under `testdata/`.
4. Register in `registry/algorithms.toml` and regenerate (`cargo xtask registry-generate` / `registry-check`).
5. If approved-path: wire through `pqcore-module` only when evidence/policy allows.
6. If C ABI needed: add FFI export + header regen + export-list/count checks.
7. Update docs (`README.md`, this guide, CRATESIO strategy) with honest status.

### New SIMD/HW backend

1. Implement the algorithm's kernel trait (`*Kernel`) in a separate crate (`crates/simd/` or platform/hw crate).
2. Keep it allocation-free/panic-free and bit-identical to the portable reference.
3. Add differential tests against `Portable*Kernel` for all supported parameter sets.
4. Do not claim speedups/side-channel resistance without measurements/evidence.
5. Expose an explicit constructor (`new()`) and document selection (`*_with_kernel`).

## Verification expectations before PR/release

- `cargo fmt --all -- --check`
- `cargo check`/`cargo test` for touched crates (and workspace gates as required)
- `cargo xtask deps` / `cargo xtask registry-check` when registry/deps change
- `scripts/check-approved-set.sh` and ABI checks when module/FFI surface changes
- Regenerate SBOM/header/generated registry files when required by the change

## Security / claims

- Report vulnerabilities per `SECURITY.md`.
- Do not claim "FIPS validated/certified", CAVP/CMVP certificate, CC/EUCC, or silicon validation without evidence.
- Experimental/non-approved algorithms must remain clearly labeled.
