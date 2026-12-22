# PQCore delivery todo

This file is the active work tracker. Checked items have local evidence in the
repository. Nothing here is a FIPS 140-3 validation or certification claim.

## 1. Testing architecture

- [x] Define the test hierarchy and placement rules in `docs/TESTING.md`
      (production source has no test code; black-box tests live in `tests/`;
      vector corpora live in `testdata/`; host-only differential harnesses live
      in `pqcore-vectors`; fuzz targets live in `verification/fuzz/`; proofs
      live in `kani/`).
- [x] Migrate the remaining embedded tests out of production source files.
- [x] Import the Dart `pqcrypto` ML-KEM KAT corpus (1000 vectors per level)
      into `testdata/mlkem/` with hashes and MIT provenance recorded.
- [x] Add a KAT parser/harness that verifies all 3000 vectors and fails on any
      missing field or hash mismatch.
- [x] Add the Dart `pqcrypto` ML-KEM ACVP prompt/expectedResults corpus and a
      runner for keyGen, encapsulation, decapsulation, and key-check groups.
- [x] Add negative tests for length, modulus, secret-key hash, and malformed
      ciphertext inputs.

## 2. ML-KEM (FIPS 203), all levels

- [x] Add a reusable scalar ML-KEM kernel in `pqcore-math`
      (`NTT`, `INTT`, `MultiplyNTTs`, field arithmetic, compression helpers)
      with no panics, indexing, `as` casts, or unchecked arithmetic.
- [x] Implement ML-KEM-512, ML-KEM-768, and ML-KEM-1024 in `pqcore-mlkem`
      using `pqcore-hash`, `pqcore-ct`, `pqcore-secret`, and the owned kernel.
- [x] Match Dart `pqcrypto` byte-for-byte: `G(d || k)` keygen, deterministic
      encapsulation, constant-time implicit rejection, strict modulus and
      secret-key hash checks.
- [x] Expose deterministic entry points for KATs plus the `Kem` trait with RBG
      sampling and zeroization.
- [x] Keep `pqcore-mlkem` free of allocation, `std`, `unsafe`, and test code
      in production modules; keep all ML-KEM tests under `tests/` or the
      host-only vector harness.
- [x] Add per-level tests: metadata, roundtrip, tamper/implicit rejection,
      input validation, compression boundaries, NTT/INTT/Basemul reference
      checks, CBD checks, and all-level KAT runs.
- [x] Do not mark ML-KEM registry rows `approved`: ACVP/CMVP evidence is still
      absent, so rows stay `draft`.

## 3. Entropy for QRNGs, TRNGs, and mobile

- [x] Write `docs/ENTROPY.md` covering source classes, startup and continuous
      health tests, conditioning, fail-closed behavior, DRBG seeding, ID
      Quantique QRNG driver contract, generic TRNGs, and Android/iOS guidance.
- [x] Implement `pqcore-entropy` (no_std, allocation-free): SP 800-90B-style
      repetition-count and adaptive-proportion continuous health tests,
      startup checks, SHAKE256 conditioning, and a checked entropy adapter
      implementing the module `Entropy` trait.
- [x] Implement an ID Quantique QRNG chip adapter behind a transport-agnostic
      driver trait: chunked raw reads, device health/status checks before and
      after reads, startup gating, and fail-latched errors; test with a mock
      device only (no silicon claim).
- [x] Implement mobile platform guidance/adapters: Android (`getrandom` or
      `java.security.SecureRandom` callback) and iOS (`SecRandomCopyBytes`
      callback) treated as OS CSPRNGs, with an optional mixed hardware source.
- [x] Add a fail-closed test matrix: stuck-at/low-entropy raw streams, device
      health failure, short reads, startup failure, and successful DRBG
      instantiation through the module boundary.

## 4. SIMD and reusable kernels

- [x] Define a backend-neutral ML-KEM polynomial kernel trait in the shared
      math crate; keep the portable kernel as the reference.
- [x] Add a separate SIMD backend crate (no changes to `pqcore-mlkem`'s
      `forbid(unsafe_code)` boundary) with bit-identical differential tests
      against the portable kernel over corpus and deterministic inputs.
- [x] Document hardware/SIMD translation boundaries and measured results
      honestly (compile-time and functional evidence only unless measured).

## 5. FIPS 202 (Keccak-f[1600], SHA-3, SHAKE)

- [x] Write `docs/FIPS202.md` defining the full FIPS 202 scope (permutation,
      sponge, SHA3-224/256/384/512, SHAKE128/256), current gaps, API invariants,
      zeroization, test hierarchy, vectors, Kani, and CAST alignment.
- [x] Close the planned FIPS 202 gaps in `pqcore-hash`: add `Sha3_224` and
      `Sha3_384`, incremental SHAKE output, sponge/state/HMAC-pad zeroization
      via `pqcore-secret`, and keep the typed, panic-free API.
- [x] Move the hash tests out of `src/tests.rs` into
      `crates/core/pqcore-hash/tests/` and add the `docs/TESTING.md` evidence
      suite (padding boundaries, chunk schedules, incremental squeeze,
      permutation checks, negative states).
- [x] Import checked-in NIST SHA-3/SHAKE vector files into `testdata/fips202/`
      with provenance and hashes; run all variants through the host-only
      `pqcore-vectors` harness, including an independent oracle cross-check.
- [x] Add bounded Kani proofs for sponge position/rate/padding invariants and
      align module CAST coverage for every exposed FIPS 202 variant.
- [x] Keep registry rows `draft`; local vectors and tests are not CAVP/ACVP
      validation.

## 6. MCP development tooling (Rust and security)

- [x] Add project-local `opencode.json` with pinned `rust-analyzer`,
      `semgrep`, and `github` MCP servers, no committed secrets, minimal
      read-only toolsets, and explicit deny rules for cloud/write tools.
- [x] Add `scripts/install-mcp-tools.sh` (pinned rust-analyzer component,
      `rust-analyzer-mcp` 0.4.0, Semgrep 1.190.0 offline cache, checksum-pinned
      GitHub MCP 2.4.1) and `scripts/mcp-github.sh` (read-only stdio wrapper
      using environment or existing `gh` token without logging it).
- [x] Add `.semgrep/pqcore.yml` local rules for non-boundary `unsafe`,
      production unchecked unwrap/expect, and private-key material; verify
      positive fixture detection and zero findings on current tracked `src/`.
- [x] Document the MCP trust model, token handling, guardrails, and local
      verification in `docs/MCP.md`.
- [x] Verify `opencode mcp list` shows all configured servers connected; verify
      stdio handshakes/tool lists, a real rust-analyzer tool call, and offline
      Semgrep MCP configuration.
- [x] Before CI/developer rollout, review token least-privilege guidance,
      optional remote MCP additions (default disabled), and add an MCP smoke
      check to developer onboarding if needed. (Token scope table added to
      `docs/MCP.md`; `opencode.json` still configures only the three local
      stdio servers with no remote entries; `scripts/check-mcp.sh` validates the
      config offline and passes.)

## 7. Verification and reporting

- [x] Run `cargo fmt`, Clippy with `-D warnings`, workspace tests, doc tests,
      rustdoc, `no_std`, hygiene, size, FFI, registry, deps, and Kani gates.
- [x] Update `docs/REQUIREMENTS.md`, `docs/RESULTS.md`, encrypted-claim-safe
      wording, and `README.md` with the new evidence and remaining gaps.
- [x] Leave every registry row `draft`; document that real ACVP and laboratory
      evidence are still external prerequisites.

## 8. Tightening backlog (before the next slice)

Priority order, highest FIPS impact first. Nothing here is complete unless
checked.

- [x] Implement the ML-KEM pairwise consistency test after key generation
      (encapsulate to the new key, decapsulate, compare) and wire it into the
      module key-generation service (PQC-FIPS-005).
- [x] Add an entropy-source declaration (class, assessed min-entropy) that the
      module records before key generation; approved-mode refusal without it
      (PQC-FIPS-009).
- [x] Complete the module-wide zeroization audit: every error path, stack
      copy, and temporary buffer, with evidence where testable.
- [x] Extend ctgrind: invalid-ciphertext paths for 768/1024, SHA-512 and
      HMAC-SHA512, incremental SHAKE, the SIMD backend, and a key-generation
      scenario where public values are kept defined. (Key generation is
      excluded: rejection sampling branches on `rho`, which is a public output.)
- [x] Add an informational dudect-style timing harness and record honest,
      noise-aware results; add a disassembly review checklist for secret-path
      symbols. (t < 1 in that run; the harness enforces no threshold. The
      multi-target disassembly review was completed later: see
      `docs/CT_REVIEW.md`.)
- [x] Expand the Miri subset with an ML-DSA kernel/metadata run; keep the
      excluded heavy corpora and rejection loops documented.
- [x] Add an ML-KEM decapsulation fuzz target (arbitrary secret key and
      ciphertext) and an incremental-XOF fuzz target; run short campaigns and
      record results. (`verification/fuzz/fuzz_targets/mlkem_decaps.rs` covers
      a fully arbitrary key plus a valid-key/arbitrary-secret-vector path;
      `shake_incremental.rs` compares incremental and one-shot SHAKE256.
      `PQCORE_FUZZ_SECONDS=15 scripts/run-fuzz-campaigns.sh mlkem_decaps
      shake_incremental`: mlkem_decaps 1,762 execs / cov 637 / 0 crashes and
      shake_incremental 67,688 execs / cov 72 / 0 crashes, no artifacts.)
- [x] Extend the portability matrix: wasm32 and thumbv7em builds for every
      `no_std` crate, s390x checks for ML-KEM/entropy/SIMD/module.
- [x] Add size budgets for ML-KEM, entropy, SIMD, and DRBG, and measure
      worst-case stack for ML-KEM operations (PQC-RES-003, PQC-PORT-004).
- [x] Add ctgrind and `cargo-deny` to `scripts/check.sh`; keep Miri and Kani as
      separate long gates.
- [x] Generate an SBOM and verify a reproducible build (PQC-BLD-001/004).

## 9. ML-DSA (FIPS 204), all levels

- [x] Import the Dart `pqcrypto` ML-DSA KAT corpus (raw/pure/hashed,
      deterministic/hedged, all three levels) into `testdata/mldsa/` with
      provenance recorded.
- [x] Implement the FIPS 204 keygen, sign, and verify engine (Algorithms 6 to
      8) over the owned NTT, rounding, sampling, and packing kernels.
- [x] Replace the ML-DSA-65-only stub with the typed per-level API
      (`MlDsa44`, `MlDsa65`, `MlDsa87`), external and internal entry points,
      context strings, and the `Signature` kind trait.
- [x] Add the public HashML-DSA API with all 12 FIPS 204 Table 2 pre-hash
      OIDs and per-level default pre-hashes.
- [x] Add module keygen (with pairwise consistency), sign, and verify services
      for all three levels, plus three ML-DSA CASTs (20 total).
- [x] Import the Dart `pqcrypto` ML-DSA ACVP corpora (keyGen, sigGen, sigVer)
      into `testdata/mldsa/acvp/` and run all 615 cases through the host-only
      `pqcore-vectors` harness, including external/internal interfaces,
      `externalMu`, all 12 pre-hashes, and deterministic/hedged signing.
- [x] Add ML-DSA NTT, rounding, and packing scenarios to ctgrind and document
      the intentionally variable-time signing and sampling loops.
- [x] Add an ML-DSA subset to the Miri gate (kernels plus metadata).
- [x] Add ML-DSA Kani harnesses (7 proofs over rounding, packing, and
      sampling bounds).
- [x] Import Wycheproof ML-DSA and ML-KEM corpora with SHA-256 pins and strict
      runners: ML-DSA 1138/1138 (284 sign_seed, 217 sign_noseed, 595 verify,
      42 rejected-shape), ML-KEM 1698/1698 (300 keygen, 399 encaps, 483 decaps,
      516 rejected-shape); FIPS 204 verify rejects `||z||_inf >= gamma1 - beta`.
- [x] Extend the informational Welch timing harness to ML-DSA NTT, rounding,
      and packing; add ML-DSA to the CI Kani matrix and install Valgrind
      headers in the timing job.
- [x] Restructure `eq_bytes_matches_slice_equality` Kani proof with concrete
      slice lengths so CBMC completes quickly without losing exhaustive length
      coverage.
- [x] Keep ML-DSA registry rows `draft` (verified in `registry/algorithms.toml`):
      no NIST ACVP/CAVP certificate exists.

## Current turn log

- Started from clean baseline commit `ee9d777`; created tracker, test-data
  provenance, and implementation plan.
- Added planned/verified MCP setup (`opencode.json`, install and GitHub
  wrappers, local Semgrep rules, `docs/MCP.md`) and FIPS 202 plan
  (`docs/FIPS202.md`) in response to the latest requests.
- Added `testdata/mlkem/` Dart `pqcrypto` KAT corpora and provenance README.
- Local MCP evidence: `opencode mcp list` shows `github`, `rust-analyzer`, and
  `semgrep` connected; manual stdio probes confirmed 11 rust-analyzer LSP
  tools, 4 local-only Semgrep tools, and 13 read-only GitHub security/CI tools.
- Arithmetic tuning background job completed: the simple Barrett constant
  20159 with shift 26 is not unconditional for all 12-bit inputs; ML-KEM
  field reduction uses an explicitly bounded/corrected reduction.
- Completed FIPS 202: all six variants, incremental `ShakeReader`, volatile
  sponge/HMAC-pad zeroization, NIST corpus harness with independent oracle,
  hash Kani proofs (6 harnesses, verified), and full module CAST coverage.
- Implemented ML-KEM-512/768/1024 with deterministic APIs, validation,
  constant-time implicit rejection, and zeroization; 3000/3000 Dart KAT
  vectors and 240 ACVP-style cases pass; Kani proofs cover the scalar kernel.
- Migrated every embedded test out of production `src/`; workspace Clippy is
  clean.
- Added `pqcore-entropy`: health tests, startup diversity, SHAKE256
  conditioning, checked fail-latched adapter, mock-tested ID Quantique QRNG
  transport, Android/iOS CSPRNG callbacks, mixed hardware/OS entropy, and
  module-boundary DRBG seeding tests; wrote `docs/ENTROPY.md`.
- Added the backend-neutral `MlKemKernel` trait with the portable reference
  and a separate safe lane-structured `pqcore-mlkem-simd` backend; differential
  tests prove bit-identical results against the portable kernel.
- Audited platform entropy coverage, documented the matrix in
  `docs/ENTROPY.md`, added a Windows `BCryptGenRandom` callback adapter, and
  added an aarch64 workspace cross-check to CI (local aarch64 check passes).
- ctgrind harness extended to 15 scenarios in that pass (now 45 scenarios x
  debug/release = 90 Valgrind runs) and passes in debug and release; the
  informational timing harness reported |t| < 1 in that run with no threshold
  enforced; ML-KEM stack measured at <= 40 KiB against the 64 KiB normative
  embedded budget.
- Portability gate builds all 28 `no_std` crates for wasm32 and thumbv7em and
  checks aarch64 and s390x; SBOM (`sbom/pqcore.spdx`) and a reproducible FFI
  static library (two clean builds, identical SHA-256) are verified.
- Added `docs/SECURITY_ARGUMENT.md` mapping the FO/IND-CCA2 assumptions to
  code and evidence, and `docs/CT_REVIEW.md` for the disassembly review.
- Raised the math and module size budgets after ML-KEM landed, with measured
  values recorded in `docs/RESULTS.md`; fixed a wildcard path dependency in
  `pqcore-vectors` so `cargo-deny` passes; made the fuzz-target check blocking
  in `scripts/check.sh`.
- Implemented ML-DSA-44/65/87 end to end (FIPS 204 keygen, sign, verify) and
  replaced the ML-DSA-65 stub with the typed per-level API, internal/external
  entry points, context strings, and HashML-DSA with all 12 Table 2 OIDs.
- Added ML-DSA module services (keygen with pairwise consistency, sign,
  verify), three ML-DSA CASTs (20 total), and the accompanying FIPS docs.
- Imported the Dart `pqcrypto` ML-DSA ACVP corpora and added the strict
  host-only keyGen/sigGen/sigVer runner: 615/615 cases pass, including
  `externalMu`, the internal interface, all pre-hashes, and hedged signing.
- Added ML-DSA ctgrind scenarios, a Miri subset, and 7 Kani harnesses; the
  signing and sampler rejection loops are documented as intentional
  variable-time operations.
- Added Wycheproof runners for ML-KEM and ML-DSA, fixed the FIPS 204 verify
  norm-bound rejection, and pinned every corpus count and file hash.
- Extended the informational Welch t timing harness to ML-DSA kernels,
  installed Valgrind headers in the CI timing job, added ML-DSA to the Kani
  matrix, and made the `pqcore-ct` slice-equality proof finish quickly while
  keeping exhaustive concrete lengths.
- Updated Miri invocation to resolve the locked workspace online (offline
  resolution failed to load workspace-only crates on a fresh runner), fixed
  the rustdoc link, and refreshed the fuzz lockfile and SBOM.
- Refreshed RISC-V `.text` budgets after the completed FIPS 202 bit-sponge and
  ML-DSA module services/CASTs grew measured sizes to hash 29978 B and module
  33243 B; set hash 32768 B and module 40960 B with recorded headroom.
- Added `scripts/check-ci-local.sh` (full CI-equivalent gate, fail-closed on
  missing tools, targets, or gates), wired `.githooks/pre-commit` to
  `scripts/check-fast.sh` and `.githooks/pre-push` to the full gate, and added
  `scripts/install-git-hooks.sh`; installed the hooks locally
  (`core.hooksPath=.githooks`) so failing checks block commits and pushes.
- Reconciled README/RESULTS/TODO counts and evidence (Kani, ctgrind, 57 FIPS
  202 vectors, ML-KEM and ML-DSA Wycheproof corpora, Miri/timing evidence) and
  added ML-DSA zeroization audit rows; the 2026-12-21 entry below carries the
  current measured counts.
- 2026-12-21: closed the remaining fuzz and MCP items. `mlkem_decaps` now runs
  decapsulation with a valid key and arbitrary secret-vector/ciphertext bytes
  (short inputs zero-padded) in addition to the fully arbitrary key path;
  `PQCORE_FUZZ_SECONDS=15 scripts/run-fuzz-campaigns.sh mlkem_decaps
  shake_incremental` passed with 0 crashes and no artifacts (numbers in the
  checked item above). Tightened the fine-grained GitHub token scope table in
  `docs/MCP.md`, confirmed no remote MCP server is configured, and added
  `scripts/check-mcp.sh` (offline config validation; passes).
- 2026-12-21 measured state: 40 registry algorithm rows (all `draft`), 84 Kani
  harnesses verified (9 math, 6 hash, 8 ct, 3 secret, 28 ML-DSA, 16 SLH-DSA,
  5 HQC, 2 FN-DSA, 4 LMS, 3 XMSS; an earlier tally of 68 omitted SLH-DSA),
  45 ctgrind scenarios x 2 profiles = 90 Valgrind runs plus 21
  gated / 4 recorded Callgrind scenarios, 29 `no_std` crates in the portability
  matrix (wasm32 and thumbv7em builds, aarch64 workspace check, s390x checks),
  and 20 fuzz targets defined in `verification/fuzz/Cargo.toml` (14 in the
  default campaign script). Nothing here is FIPS 140-3 validation.
