# PQCore

A pure Rust post-quantum cryptography workspace designed, from the first
commit, to be submittable for FIPS 140-3 validation.

> **Claim boundary:** PQCore is *designed to be submitted* for FIPS 140-3
> validation. It is **not validated, certified, or compliant**, no certificate
> exists, and no algorithm in this pass is ACVP-approved. Nothing here is
> "FIPS ready" without that qualification.

The scaffolding discipline is *aligned with, not certified to* NASA NPR 7150.2D
and JPL Power of Ten practices. No NASA or JPL review has occurred.

## Why this shape

A validated module is a small, frozen, owned cryptographic boundary inside a
much larger project. PQCore keeps that boundary in `pqcore-module`, keeps
non-approved algorithms outside it, and keeps every claim tied to registry
evidence.

```text
+------------------------------ platform adapters -------------------------------+
|  pqcore-platform-std   pqcore-platform-wasm   pqcore-platform-baremetal        |
|  entropy + integrity region (one operational environment each)                |
+------------------------------------+-------------------------------------------+
                                     |
+------------------------------------v-------------------------------------------+
|                          pqcore-module  (BOUNDARY)                            |
|  lifecycle FSM | integrity test | CASTs | HMAC_DRBG | service indicator         |
|  Operational typestate: services exist only here                                |
+--------+------------------+------------------+---------------------+-----------+
         |                  |                  |                     |
   pqcore-mlkem       pqcore-mldsa       pqcore-slhdsa        pqcore-lms/xmss
   (FIPS 203)         (FIPS 204)         (FIPS 205)           (SP 800-208)
         |                  |                  |                     |
+--------v------------------v------------------v---------------------v-----------+
|  pqcore-hash | pqcore-math | pqcore-drbg | pqcore-registry | pqcore-ct          |
|  pqcore-secret (the only core-tier unsafe: volatile zeroization)               |
+------------------------------------+-------------------------------------------+
                                     |
                              pqcore-types
                                     |
              registry/algorithms.toml (single source of truth)
```

Experimental crates (`pqcore-fndsa`, `pqcore-hqc`) sit outside the boundary and
are never reachable from the module.

## Crates

| Crate | Responsibility | Status |
| --- | --- | --- |
| `pqcore-types` | IDs, size contracts, typed errors, service indicator, kind traits | implemented |
| `pqcore-ct` | Constant-time masks, selects, comparisons | implemented |
| `pqcore-secret` | Volatile zeroization and secret containers (only core-tier unsafe) | implemented |
| `pqcore-hash` | SHA-224/256/384/512, SHA-512/224, SHA-512/256, SHA3-224/256/384/512, SHAKE128/256, HMAC | implemented and KAT-tested |
| `pqcore-math` | Modular arithmetic, Barrett/Montgomery, generic NTT, polynomial ops, ML-KEM scalar kernel and backend trait | implemented |
| `pqcore-drbg` | SP 800-90A HMAC_DRBG (SHA-256) and entropy contract | implemented |
| `pqcore-registry` | Generated tables from `registry/algorithms.toml` | implemented |
| `pqcore-module` | **Boundary**: lifecycle, integrity, CASTs, DRBG, services | implemented, no approved services |
| `pqcore-mlkem` | ML-KEM-512/768/1024 (FIPS 203), deterministic APIs, validation, `Kem` trait | implemented; registry rows `draft` |
| `pqcore-mldsa` | ML-DSA-44/65/87 (FIPS 204), typed API, HashML-DSA with all 12 pre-hash OIDs | implemented; registry rows `draft` |
| `pqcore-slhdsa` | SLH-DSA (FIPS 205), all 12 sets, pure and HashSLH-DSA | implemented; registry rows `draft` |
| `pqcore-slhdsa-simd` | Lane-structured SLH-DSA hash/tree backend | implemented, bit-identical differential tests |
| `pqcore-hqc` | HQC (planned FIPS 207), HQC-128/192/256, experimental | implemented outside the boundary; registry rows `draft` |
| `pqcore-hqc-simd` | Lane-structured HQC arithmetic backend | implemented, bit-identical differential tests |
| `pqcore-lms`, `pqcore-xmss` | Stateful hash-based signatures (SP 800-208): LMS/HSS and XMSS/XMSS^MT | implemented; verification candidate, keygen/signing non-approved development feature |
| `pqcore-fndsa` | Experimental FN-DSA (Falcon, FIPS 206 draft) plugin outside the boundary | implemented experimental (see `docs/planning/FN_DSA.md`) |
| `pqcore-platform-std` | OS entropy and file-backed integrity region | implemented, locally tested |
| `pqcore-entropy` | Health tests, SHAKE256 conditioning, QRNG/TRNG/mobile adapters | implemented, mock-tested only |
| `pqcore-mlkem-simd` | Lane-structured ML-KEM polynomial backend | implemented, bit-identical differential tests |
| `pqcore-mldsa-simd` | Lane-structured ML-DSA polynomial backend | implemented, bit-identical differential tests |
| `pqcore-keccak-simd` | Lane-structured multi-buffer Keccak backend | implemented, bit-identical differential tests |
| `pqcore-hash-simd` | Four-way multi-buffer SHA-256/SHA-512 backend with AVX2/NEON compression kernels | implemented, bit-identical differential tests |
| `pqcore-fndsa-simd`, `pqcore-lms-simd`, `pqcore-xmss-simd` | Lane-structured FN-DSA, LMS/LM-OTS, and XMSS/WOTS+ backends | implemented, bit-identical differential tests |
| `pqcore-platform-wasm`, `pqcore-platform-baremetal` | Host/board-supplied entropy and image | provided, not hardware-tested |
| `pqcore-hw-backend` | Kernel offload seam for NTT, ML-KEM, ML-DSA, SLH-DSA, Keccak, HQC, FN-DSA, LMS, and XMSS with bit-identical software backends | implemented; masked representation reserved and rejected |
| `pqcore-ffi` | C ABI for the module boundary | implemented |
| `pqcore-ref` | Literal SHA-256 executable specification | implemented |
| `pqcore-vectors` | KAT loading and differential harness against independent oracles | implemented |
| `xtask` | Registry generation/checks, dependency edges, traceability, HW lint, gates | implemented |

## What is real in this pass

- Working SHA-2, SHA-3, SHAKE, and HMAC with NIST FIPS 202 corpus vectors and
  differential tests against independent `sha2`/`sha3` oracles.
- Working ML-KEM-512/768/1024, byte-compatible with the Dart `pqcrypto`
  reference: 3000/3000 KAT records, 240 ACVP-style cases, and 1698/1698
  Wycheproof cases pass.
- Working ML-DSA-44/65/87 (FIPS 204) with external/internal interfaces,
  external-mu, context strings, and HashML-DSA: 615/615 Dart `pqcrypto`
  ACVP-style cases (75 keyGen, 360 sigGen, 180 sigVer) and 1138/1138
  Wycheproof cases pass; module keygen PCTs, sign/verify services, and three
  CASTs are implemented.
- Working SLH-DSA (FIPS 205) for all 12 parameter sets with pure and
  HashSLH-DSA interfaces; the checked-in NIST ACVP sample corpus has 1,248
  cases (120 keyGen, 624 sigGen, 504 sigVer). No NIST validation.
- Working HQC-128/192/256 outside the boundary: 300 checked-in KAT records
  (100 per set, run in release), intermediate-value oracles, and pairwise
  consistency tests. HQC has no ACVP corpus.
- Eight lane-structured, `no_std` SIMD backends (ML-KEM, ML-DSA, SLH-DSA,
  Keccak, HQC, FN-DSA, LMS, XMSS), each bit-identical to its portable
  reference by differential tests. Five of them (ML-KEM, ML-DSA, Keccak, HQC,
  hash) also carry isolated AVX2/NEON intrinsics with safe fallbacks; no
  speedup claim is made.
- Eight hardware-boundary modules in `pqcore-hw-backend` (FN-DSA, HQC,
  Keccak, LMS, ML-DSA, ML-KEM, SLH-DSA, XMSS) plus the NTT seam, with
  bit-identical software reference accelerators. Only the `Plain`
  representation is supported; `Masked` is reserved and always rejected.
- 84 bounded Kani harnesses defined in the workspace (math 9, hash 6,
  `pqcore-ct` 8, secret 3, ML-DSA 28, SLH-DSA 16, HQC 5, FN-DSA 2, LMS 4
  (the level-counter harness needs the `signing` feature), XMSS 3), all
  verified in the recorded run; a Miri kernel/metadata subset;
  46 ctgrind scenarios defined, with the last recorded run covering 45 in
  debug and release (90 Valgrind runs); a Callgrind instruction/branch-count
  comparison with 21 gated scenarios; and an informational Welch t timing
  harness.
- Working HMAC_DRBG with an independently generated KAT.
- A working module lifecycle and typestate boundary, streaming integrity check,
  twenty-one CASTs, DRBG, ML-KEM, ML-DSA and SLH-DSA services, pairwise consistency tests,
  and stable C ABI.
- Entropy health testing, conditioning, fail-latched QRNG/mobile adapters, and
  DRBG seeding through the module boundary (mock sources only).
- A working registry pipeline: TOML -> generated Rust -> FIPS table, gated by
  `cargo xtask registry-check`.
- Constant-time helpers, volatile zeroization, and a fixed-capacity NTT.

## What is deliberately not implemented

- LMS/XMSS key generation and signing as an *approved* service. The software
  implementations exist as non-approved development features; SP 800-208
  restricts approved key generation and signing to hardware cryptographic
  modules, and this repository has no such module.
- NIST ACVP sessions or CAVP certificates, approved-mode services, operator
  authentication, and any validation. The checked-in ACVP-style and Wycheproof
  corpora are not a NIST validation.
- RTL, co-simulation, masked kernels, or a full accelerator.
- A proof of constant-time behavior; the timing harness is informational and
  noisy, ctgrind covers exercised scenarios only, and the recorded multi-target
  disassembly review is static evidence, not a proof.

## Verification

Recorded results from this environment. Re-run the commands to refresh them.
Nothing here is a validation or certification result.

| Gate | Result |
| --- | --- |
| Format / lint | `cargo fmt --check`, clippy `-D warnings`, 60-line functions, no `as` casts, no unchecked arithmetic |
| Tests | pass: 474 tests executed with 0 failures (3 release-only HQC KAT suites ignored) across 110 suites in the debug workspace run; the SLH-DSA ACVP vector binary (4 tests) and the SLH-DSA hardware-adapter end-to-end test pass separately in release, as do the HQC KAT suites |
| Hash differential | 57 FIPS 202 corpus vectors executed, plus differential oracles against `pqcore-ref` and `sha2`/`sha3` |
| Kani | 84 harnesses defined and verified: math 9 (2 generic + 7 ML-KEM kernels), hash 6, ct 8, secret 3, ML-DSA 28, SLH-DSA 16, HQC 5 (needs `-Z stubbing`), FN-DSA 2, LMS 4, XMSS 3; all ten crates are in the local CI gate |
| Miri | pass: all 9 steps in 2,425 s (40m25s) with no `--skip`; every selected test function executed, loops scaled under `cfg(miri)`, strict provenance; CI runs one job per step (`PQCORE_MIRI_STEP`) |
| ctgrind | pass (last recorded): 45 scenarios x debug/release (90 Valgrind runs); 46 scenarios are defined in `verification/ct` now |
| CT counts | pass: 21 gated scenarios with identical Ir/Bc/Bi across secret classes; 4 recorded; dynamic evidence, not a proof |
| Timing | informational Welch t harness; noisy, not a proof |
| Wycheproof | pass: ML-KEM 1698/1698, ML-DSA 1138/1138 |
| `no_std` targets | 29 crates in the matrix, all built for `riscv32imac`; `wasm32` and `thumbv7em` builds for every matrix crate; workspace checks for `aarch64`; hash/math/module/mlkem/entropy/mlkem-simd/drbg compile for big-endian `s390x` |
| Size budgets | pass: riscv32imac `.text` hash 37,017/38,912 B, math 5,838/8,192 B, drbg 1,904/4,096 B, mlkem 15,551/20,480 B, entropy 1,029/4,096 B, mlkem-simd 2,304/8,192 B, module 60,898/65,536 B. ML-KEM worst-case stack measured <= 40 KiB against the 64 KiB normative embedded budget |
| Registry | 40 algorithms, generated table fresh, no approved row without evidence |
| C header | cbindgen diff, C11 `_Static_assert`s, C++17 include |
| C ABI | C link/run smoke over the static library |
| Memory safety | no-alloc, unsafe-inventory, and hygiene scripts |
| Supply chain | exact pins, committed lockfile, SBOM freshness, reproducible FFI build, cargo-deny |

## Commands

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --all-targets --locked
cargo test --workspace --doc --locked
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --locked

scripts/check-no-std.sh
scripts/check-no-alloc.sh
scripts/check-unsafe.sh
scripts/check-hygiene.sh
scripts/check-size.sh
scripts/check-headers.sh
scripts/check-ffi-smoke.sh

cargo run -p xtask -- registry-check
cargo run -p xtask -- deps
cargo run -p xtask -- hw-lint
cargo run -p xtask -- trace
cargo run -p xtask -- verify

# Kani 0.68.0 installed by scripts/install-kani.sh:
cargo kani -p pqcore-math
cargo kani -p pqcore-hash
cargo kani -p pqcore-ct
cargo kani -p pqcore-secret
cargo kani -p pqcore-mldsa
cargo kani -p pqcore-slhdsa
cargo kani -p pqcore-hqc -Z stubbing
cargo kani -p pqcore-fndsa
cargo kani -p pqcore-lms --features signing
cargo kani -p pqcore-xmss

scripts/check-miri.sh
scripts/check-ctgrind.sh
scripts/check-ct-counts.sh
cargo run --release --bin timing --manifest-path verification/ct/Cargo.toml --locked

# One-time per clone: enable blocking pre-commit and pre-push hooks.
scripts/install-git-hooks.sh
# Full CI-equivalent gate (also runs from .githooks/pre-push).
scripts/check-ci-local.sh
```

`.githooks/pre-commit` runs the fast format/lint/hygiene gate. `.githooks/pre-push`
runs `scripts/check-ci-local.sh`, which mirrors every executable CI job locally
and fails closed if a required tool, target, or gate is missing, so a failing
check blocks the push instead of surfacing in GitHub Actions.

## Layout

```text
pqcore/
├── registry/algorithms.toml      single source of algorithm truth
├── crates/core/                 types, ct, hash, math, drbg, registry, abi
├── crates/secret/               volatile zeroization
├── crates/algos/                algorithm plugins (+ experimental/)
├── crates/module/               THE cryptographic boundary
├── crates/platform/             entropy, operational environments + HW backend
├── crates/ffi/                  C ABI
├── crates/tools/                reference spec and vectors
├── hw/                          golden vectors, RTL, co-simulation
├── verification/                fuzz, props, ct, interop, conformance, evidence
├── docs/                        FIPS drafts, hardware spec, ADRs, trades
├── xtask/                       workspace automation
└── include/pqcore.h             generated C header
```

## Documentation

The full index is [`docs/README.md`](docs/README.md). The main entry points:

| Document | What it answers |
| --- | --- |
| [`docs/REQUIREMENTS.md`](docs/REQUIREMENTS.md) | Requirement status |
| [`docs/TESTING.md`](docs/TESTING.md) | Where tests, proofs, and evidence live |
| [`docs/RESULTS.md`](docs/RESULTS.md) | Recorded gate results and the Kani tally |
| [`docs/BENCHMARKS.md`](docs/BENCHMARKS.md) | Callgrind counts and informational wall-clock medians |
| [`docs/FIPS_BOUNDARY.md`](docs/FIPS_BOUNDARY.md) | Cryptographic boundary and claim limits |
| [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md) | Adversaries and trust boundaries |
| [`docs/SECURITY_ARGUMENT.md`](docs/SECURITY_ARGUMENT.md) | ML-KEM argument map and proof obligations |
| [`docs/CT_REVIEW.md`](docs/CT_REVIEW.md) | Constant-time review checklist |
| [`docs/planning/README.md`](docs/planning/README.md) | Algorithm and platform plans |

`PQCORE_SCAFFOLD.md` records the original scaffold and phase plan; `TODO.md`
tracks open work. Both are working documents, not evidence.

## Roadmap

Phase 0 decisions are recorded in `docs/adr/`. Phase 1 foundations are
implemented for hashes, DRBG, registry, module boundary, C ABI, and tools.
Phases 2 (ML-KEM) and 3 (ML-DSA) are implemented for all parameter sets and
backed by the Dart `pqcrypto` KAT/ACVP-style corpora and Wycheproof vectors.
Phase 4 (SLH-DSA) is implemented for all 12 sets against the NIST ACVP sample
corpus; Phase 5 (LMS/XMSS) is implemented for all SP 800-208 sets. HQC and
FN-DSA are implemented as experimental crates outside the boundary. Phase 6 module work
is partially done (FSM, 21 CASTs, indicator, DRBG, ML-KEM/ML-DSA/SLH-DSA services,
keygen PCTs, policy drafts). Phases 7–9 (platforms, laboratory engagement,
hardware) are not started beyond adapters, mock entropy tests, and golden
vectors.

## Security and license

See `SECURITY` guidance in the scaffold and `docs/THREAT_MODEL.md`. Apache-2.0
(provisional; D-P1 remains open).
