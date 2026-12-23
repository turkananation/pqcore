# Testing and verification structure

Tests are evidence, not decoration, and they are not part of the shipped
cryptographic module. Production sources under `src/` must not contain
`#[cfg(test)]` blocks or inline test modules. Algorithm correctness is proven
from the public API and from the separately compiled vector harness.

## Placement rules

| Layer | Location | Purpose |
| --- | --- | --- |
| Black-box crate tests | `<crate>/tests/*.rs` | Public API behavior, negative inputs, property-style checks |
| Host-only vector harness | `crates/tools/pqcore-vectors/` | Corpus loading, differential runs, independent oracles |
| Cross-implementation interop | `verification/interop/` | Host-only byte-for-byte checks against RustCrypto, Dart `pqcrypto`, and native providers (OpenSSL, BoringSSL, AWS-LC, wolfSSL); functional evidence, never validation |
| Cross-repository conformance | `verification/conformance/` | Links the PQCore, PQVerify, PQForge HAL and PQFoundry C ABIs; checks ABI/protocol agreement and joint header inclusion |
| Vector corpora | `testdata/` | Checked-in KAT/ACVP inputs with provenance and hashes |
| Fuzz targets | `verification/fuzz/` | Panic-freedom and memory-safety smoke targets |
| Proof harnesses | `<crate>/kani/` | Bounded Kani proofs for arithmetic, masks, and bounds |
| Miri | `scripts/check-miri.sh` | UB and provenance checks over selected test binaries; every selected test function runs (no `--skip`), loops are scaled under `cfg(miri)`, and CI runs one job per step (`PQCORE_MIRI_STEP`) |
| ctgrind | `verification/ct/` + `scripts/check-ctgrind.sh` | Valgrind memory-tag checks for secret-dependent branches |
| Timing (informational) | `verification/ct/src/bin/timing.rs` | Welch t statistic; noisy, never a proof |
| Stack measurement | `verification/stack/` + `scripts/check-stack.sh` | Worst-case ML-KEM stack by child-process bisection |
| Stack measurement (RV32) | `verification/stack-riscv32/` + `scripts/check-stack-riscv32.sh` | ML-DSA verify stack high-water by stack painting under `qemu-system-riscv32` |
| Portability | `scripts/check-portability.sh` | wasm32/thumbv7em builds for every `no_std` crate, aarch64 and s390x checks |
| SBOM | `cargo xtask sbom [--check]` + `sbom/pqcore.spdx` | Deterministic SPDX 2.3 inventory |
| Reproducible build | `scripts/check-reproducible.sh` | Two clean builds of the FFI static library must hash equal |
| Cross-crate scenarios | `tests/` at repository root | End-to-end integration only when no single crate owns the setup |
| Local CI gate / hooks | `scripts/check-ci-local.sh`, `.githooks/` | Pre-commit fast checks and pre-push full CI-equivalent gate; blocks on failure or missing prerequisites |

Production crates keep `#![no_std]`, `#![forbid(unsafe_code)]` (except the
inventoried secret/FFI/platform boundaries), and no third-party dependencies.
Test-only dependencies must be isolated to `[dev-dependencies]` of host test
crates or to the host-only harness. Tests never ship in firmware images.

## Vector provenance

Every corpus directory under `testdata/` carries a `README.md` recording:

1. origin and license;
2. exact SHA-256 of every file;
3. field format and what each vector covers;
4. which harness consumes it.

A vector file is never edited in place. If a corpus changes, its hashes and
the consuming expectations change in the same review.

## What a test must state

- Every test carries a `// REQ: PQC-...` tag naming the requirement it
  supports.
- A test that cannot demonstrate a property says so in its name or comment
  (for example, `known_uncovered_case`). A roundtrip is not an
  implicit-rejection test; both are required.
- KAT runners fail on missing fields, unknown fields, duplicate counts, and
  truncated vectors instead of silently skipping them.
- Timing claims require dedicated dynamic tooling in `verification/ct/`; the
  ctgrind harness checks memory-tag flow, and `timing.rs` reports an
  informational Welch t statistic. Neither is a constant-time proof, and no
  statistical timing claim is made.

## ML-DSA evidence map

| Claim | Evidence location |
| --- | --- |
| Parameter sizes and registry ids | `crates/algos/pqcore-mldsa/tests/metadata.rs` |
| NTT, rounding, sampling, packing kernels | `crates/algos/pqcore-mldsa/tests/{kernel,rounding,sampling,packing}.rs` |
| FIPS 204 Dart KAT smoke records | `testdata/mldsa/` + `pqcore-mldsa/tests/kat.rs` (first records of pure/raw/hashed and deterministic/hedged files) |
| Full ACVP-style corpus (keyGen/sigGen/sigVer) | `crates/tools/pqcore-vectors/tests/mldsa.rs` (615 cases) |
| Wycheproof signing and verification corpus | `testdata/wycheproof/mldsa/` + `crates/tools/pqcore-vectors/tests/mldsa.rs` (1138 cases) |
| Roundtrip, context binding, HashML-DSA, externalMu | `crates/algos/pqcore-mldsa/tests/metadata.rs` |
| Module keygen/PCT/sign/verify services and CASTs | `crates/module/pqcore-module/tests/mlkem_services.rs` + `src/self_test.rs` |
| Bounded scalar proofs | `crates/algos/pqcore-mldsa/kani/proofs.rs` (28 harnesses) |
| Constant-time kernels | ctgrind scenarios + Miri kernel subset |

## ML-KEM evidence map

| Claim | Evidence location |
| --- | --- |
| Parameter sizes and registry ids | `crates/algos/pqcore-mlkem/tests/metadata.rs` |
| NTT/INTT/basemul scalar kernel | `crates/core/pqcore-math/tests/mlkem_kernel.rs` |
| FIPS 203 deterministic vectors | `testdata/mlkem/` + `pqcore-mlkem/tests/kat.rs` (first record per level) |
| Full Dart KAT + ACVP-style corpus | `crates/tools/pqcore-vectors/tests/mlkem.rs` (3000 KAT records, 240 ACVP cases) |
| Wycheproof keygen, encapsulation, decapsulation corpus | `testdata/wycheproof/mlkem/` + `crates/tools/pqcore-vectors/tests/mlkem.rs` (1698 cases) |
| Roundtrip and tamper behavior | `pqcore-mlkem/tests/kem.rs` |
| Input validation and implicit rejection | `pqcore-mlkem/tests/validation.rs` |
| Portable vs SIMD bit-identity | `crates/simd/pqcore-mlkem-simd/tests/differential.rs` (executed) |
| Hardware-adapter bit-identity | `crates/platform/pqcore-hw-backend/tests/mlkem.rs` (software reference accelerator) |
| Public boundary services | `crates/module/pqcore-module/tests/` (lifecycle + ML-KEM services) |

## SLH-DSA evidence map

| Claim | Evidence location |
| --- | --- |
| Parameter sizes and registry ids | `crates/algos/pqcore-slhdsa/tests/metadata.rs` |
| Derived `m`, `len`, and signature sizes | `crates/algos/pqcore-slhdsa/tests/params.rs` |
| Address encoding, WOTS+/XMSS/FORS/HT roundtrips | unit tests in `crates/algos/pqcore-slhdsa/src/` |
| Pure, pre-hash, context, hedged/deterministic roundtrips | `crates/algos/pqcore-slhdsa/tests/api.rs` |
| Full NIST ACVP sample corpus, all 12 sets | `testdata/slhdsa/acvp/` + `crates/tools/pqcore-vectors/tests/slhdsa.rs` (1,248 cases) |
| ACVP smoke subset | `testdata/slhdsa/acvp_smoke.txt` + `pqcore-slhdsa/tests/acvp.rs` |
| Portable vs lane-structured bit-identity | `crates/simd/pqcore-slhdsa-simd/tests/differential.rs` |
| Kernel instruction counts | `docs/BENCHMARKS.md` (SLH-DSA kernel backends) |
| CT counts and ctgrind scenarios | `verification/ct` (`slhdsa-kernel`, `slhdsa-simd-kernel`; both gated) |
| Bounded scalar proofs | `crates/algos/pqcore-slhdsa/kani/proofs.rs` (16 harnesses) |

The full corpus runs once, concurrently, with per-operation sharding:

```bash
cargo test --release -p pqcore-vectors --test slhdsa --offline -- --test-threads=4
```

No test in this repository constitutes a CMVP certificate or an ACVP
validation. Registry rows remain `draft` until real evidence exists.

## HQC evidence map

| Claim | Evidence location |
| --- | --- |
| Parameter sizes and registry ids | `crates/algos/experimental/pqcore-hqc/src/lib.rs` unit tests |
| Official KAT corpus (100 records per set) | `testdata/hqc/hqc-{1,3,5}/` + `pqcore-hqc/tests/kat.rs` (release-only) |
| Intermediate-value oracle | `pqcore-hqc/tests/behavior.rs` |
| Roundtrip, tamper, implicit rejection, validation | `pqcore-hqc/tests/{kem,validation}.rs` |
| Portable vs lane bit-identity | `crates/simd/pqcore-hqc-simd/tests/differential.rs` (all kernel ops, all sets, plus HQC-128 KEM entry points) |
| Hardware-boundary bit-identity | `crates/platform/pqcore-hw-backend/tests/hqc.rs` |
| CT counts | `scripts/check-ct-counts.sh` (`hqc-kernel`, `hqc-simd-kernel`, gated) |
| ctgrind | `scripts/check-ctgrind.sh` (`hqc-kernel`, `hqc-simd`, `hqc-hw-software`) |
| Kani | `crates/algos/experimental/pqcore-hqc/kani/` (5 harnesses; gated locally with `-Z stubbing`) |

## ML-DSA and Keccak SIMD evidence

| Claim | Evidence location |
| --- | --- |
| ML-DSA portable vs lane bit-identity | `crates/simd/pqcore-mldsa-simd/tests/differential.rs` + `end_to_end.rs` |
| Keccak multi-buffer bit-identity | `crates/simd/pqcore-keccak-simd/tests/differential.rs` + `parallelhash.rs` |
