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
   (FIPS 203)         (FIPS 204)         (typed stubs)        (verify-only stubs)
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
| `pqcore-lms`, `pqcore-xmss` | Stateful verification-only plugins | scaffold, typed `Unsupported` |
| `pqcore-fndsa`, `pqcore-hqc` | Experimental plugins outside the boundary | scaffold, typed `Unsupported` |
| `pqcore-platform-std` | OS entropy and file-backed integrity region | implemented, locally tested |
| `pqcore-entropy` | Health tests, SHAKE256 conditioning, QRNG/TRNG/mobile adapters | implemented, mock-tested only |
| `pqcore-mlkem-simd` | Lane-structured ML-KEM polynomial backend | implemented, bit-identical differential tests |
| `pqcore-platform-wasm`, `pqcore-platform-baremetal` | Host/board-supplied entropy and image | provided, not hardware-tested |
| `pqcore-hw-backend` | NTT kernel offload seam and bit-identical software backend | implemented |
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
- 54 bounded Kani harnesses across math (including the ML-KEM kernels), hash, `pqcore-ct`, secret handling,
  and ML-DSA; a Miri kernel/metadata subset; 31 ctgrind scenarios in debug and
  release (62 Valgrind runs); a Callgrind instruction/branch-count comparison
  with 10 gated scenarios; and an informational Welch t timing harness.
- Working HMAC_DRBG with an independently generated KAT.
- A working module lifecycle and typestate boundary, streaming integrity check,
  twenty CASTs, DRBG, ML-KEM and ML-DSA services, pairwise consistency tests,
  and stable C ABI.
- Entropy health testing, conditioning, fail-latched QRNG/mobile adapters, and
  DRBG seeding through the module boundary (mock sources only).
- A working registry pipeline: TOML -> generated Rust -> FIPS table, gated by
  `cargo xtask registry-check`.
- Constant-time helpers, volatile zeroization, and a fixed-capacity NTT.

## What is deliberately not implemented

- SLH-DSA, LMS, XMSS, FN-DSA, HQC operations. The plugin contracts
  exist and return typed `Unsupported`.
- NIST ACVP sessions or CAVP certificates, approved-mode services, operator
  authentication, and any validation. The checked-in ACVP-style and Wycheproof
  corpora are not a NIST validation.
- RTL, co-simulation, masked kernels, or a full accelerator.
- A proof of constant-time behavior; the timing harness is informational and
  noisy, ctgrind covers exercised scenarios only, and the recorded multi-target
  disassembly review is static evidence, not a proof.

## Verification

| Gate | Result |
| --- | --- |
| Format / lint | `cargo fmt --check`, clippy `-D warnings`, 60-line functions, no `as` casts, no unchecked arithmetic |
| Tests | 174 tests across the workspace |
| Hash differential | 57 FIPS 202 corpus vectors executed, plus differential oracles against `pqcore-ref` and `sha2`/`sha3` |
| Kani | pass: 54 harnesses (math 9: 2 generic + 7 ML-KEM kernels, hash 6, ct 8, secret 3, ML-DSA 28) |
| Miri | pass: documented kernel/metadata subset with strict provenance |
| ctgrind | pass: 31 scenarios x debug/release (62 Valgrind runs) |
| CT counts | pass: 10 gated scenarios with identical Ir/Bc/Bi across secret classes; 4 recorded; dynamic evidence, not a proof |
| Timing | informational Welch t harness; noisy, not a proof |
| Wycheproof | pass: ML-KEM 1698/1698, ML-DSA 1138/1138 |
| `no_std` targets | 20 crates build for `riscv32imac`; workspace checks for `aarch64`; hash/math/module build for `wasm32` and `thumbv7em`; hash/math compile for big-endian `s390x` |
| Size budgets | hash 29978/32768 B, math 5890/8192 B, module 33243/40960 B `.text`; ML-KEM worst-case stack <= 40 KiB |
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
├── crates/core/                 types, ct, hash, math, drbg, registry
├── crates/secret/               volatile zeroization
├── crates/algos/                algorithm plugins (+ experimental/)
├── crates/module/               THE cryptographic boundary
├── crates/platform/             operational environments + HW backend
├── crates/ffi/                  C ABI
├── crates/tools/                reference spec and vectors
├── hw/                          golden vectors, RTL, co-simulation
├── verification/                fuzz, props, ct, evidence
├── docs/                        FIPS drafts, hardware spec, ADRs, trades
├── xtask/                       workspace automation
└── include/pqcore.h             generated C header
```

## Roadmap

Phase 0 decisions are recorded in `docs/adr/`. Phase 1 foundations are
implemented for hashes, DRBG, registry, module boundary, C ABI, and tools.
Phases 2 (ML-KEM) and 3 (ML-DSA) are implemented for all parameter sets and
backed by the Dart `pqcrypto` KAT/ACVP-style corpora and Wycheproof vectors.
Phases 4–5 (SLH-DSA, LMS/XMSS) remain scaffolded plugins. Phase 6 module work
is partially done (FSM, 20 CASTs, indicator, DRBG, ML-KEM/ML-DSA services,
keygen PCTs, policy drafts). Phases 7–9 (platforms, laboratory engagement,
hardware) are not started beyond adapters, mock entropy tests, and golden
vectors.

## Security and license

See `SECURITY` guidance in the scaffold and `docs/THREAT_MODEL.md`. Apache-2.0
(provisional; D-P1 remains open).
