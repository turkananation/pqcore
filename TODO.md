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
- [ ] Before CI/developer rollout, review token least-privilege guidance,
      optional remote MCP additions (default disabled), and add an MCP smoke
      check to developer onboarding if needed.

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
      symbols. (t < 1 for all three scenarios; manual disassembly review still
      open.)
- [ ] Expand the Miri subset where it stays within budget; keep the excluded
      tests documented.
- [ ] Add an ML-KEM decapsulation fuzz target (arbitrary secret key and
      ciphertext) and an incremental-XOF fuzz target; run short campaigns and
      record results.
- [x] Extend the portability matrix: wasm32 and thumbv7em builds for every
      `no_std` crate, s390x checks for ML-KEM/entropy/SIMD/module.
- [x] Add size budgets for ML-KEM, entropy, SIMD, and DRBG, and measure
      worst-case stack for ML-KEM operations (PQC-RES-003, PQC-PORT-004).
- [x] Add ctgrind and `cargo-deny` to `scripts/check.sh`; keep Miri and Kani as
      separate long gates.
- [x] Generate an SBOM and verify a reproducible build (PQC-BLD-001/004).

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
- ctgrind harness extended to 15 scenarios and passes in debug and release;
  informational timing harness reports |t| < 1; ML-KEM stack measured at
  <= 40 KiB against a 64 KiB budget.
- Portability gate builds all 20 `no_std` crates for wasm32 and thumbv7em and
  checks aarch64 and s390x; SBOM (`sbom/pqcore.spdx`) and a reproducible FFI
  static library (two clean builds, identical SHA-256) are verified.
- Added `docs/SECURITY_ARGUMENT.md` mapping the FO/IND-CCA2 assumptions to
  code and evidence, and `docs/CT_REVIEW.md` for the disassembly review.
- Raised the math and module size budgets after ML-KEM landed, with measured
  values recorded in `docs/RESULTS.md`; fixed a wildcard path dependency in
  `pqcore-vectors` so `cargo-deny` passes; made the fuzz-target check blocking
  in `scripts/check.sh`.
