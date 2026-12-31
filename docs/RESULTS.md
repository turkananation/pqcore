# Results

Evidence produced in this environment. Nothing here is a validation or
certification result.

## 2026-12-30 update

The 2026-12-27 workspace refactor (`9c69537`) moved FN-DSA keygen to a
caller-owned `KeygenWorkspace` (NTRU solver scratch out of stack, identical
algorithm, zeroized on drop) and ML-KEM keygen/encaps/decaps to caller-owned
`MlKem*Workspace` types; pqfirmware leases them from static BSS (`SCRATCH`
union, fail-closed RAII leases, zeroized on acquire/drop). Current qemu
measurements (`pqfirmware/scripts/ci/stack_budget.json`, re-verified
2026-12-30): RV32 123 ops max 39,844 B (HQC-256 encaps), RV64 119 ops max
40,312 B; FN-DSA-512/1024 keygen 20,356/28,148 B RV32 and 20,928/28,720 B RV64;
ML-KEM-1024 keygen 14,836/15,080 B. All measured RV32/RV64/ARM/AArch64
operations fit 64 KiB with no heap.

## Environment

| Item | Value |
| --- | --- |
| Host | x86_64 Linux |
| Rust | 1.100.0 (pinned) |
| Targets verified | `x86_64-unknown-linux-gnu` (executed), `riscv32imac-unknown-none-elf` (build; ML-DSA stack probe executed under `qemu-system-riscv32`), `aarch64-unknown-linux-gnu` (workspace check), `wasm32-unknown-unknown` (build), `thumbv7em-none-eabihf` (build), `s390x-unknown-linux-gnu` (big-endian compile only) |
| Kani | 0.68.0 |
| Miri | nightly-2026-08-21 with `-Zmiri-strict-provenance -Zmiri-symbolic-alignment-check` |
| Valgrind | host package for ctgrind and timing shim headers |
| cbindgen | 0.29.4 |
| cargo-deny | 0.22.3 |

## Gates

| Gate | Command | Result |
| --- | --- | --- |
| Format | `cargo fmt --all -- --check` | pass |
| Lint | `cargo clippy --workspace --all-targets --locked -- -D warnings` | pass |
| Tests | pass: 474 passed, 0 failed, 3 ignored (release-only HQC KAT) across 110 suites in the debug workspace run. The SLH-DSA ACVP vector binary (4 tests, ~54 min) and the SLH-DSA hardware-adapter end-to-end test pass separately in release; the 3 ignored HQC KAT suites also pass in release |
| Doc tests | `cargo test --workspace --doc --locked` | pass: 0 doctests defined |
| Docs | `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --locked` | pass |
| `no_std` RISC-V | `scripts/check-no-std.sh` | pass: all 29 matrix crates build for `riscv32imac` |
| aarch64 | `cargo check --workspace --all-targets --target aarch64-unknown-linux-gnu --locked` | pass (cross-check, not executed) |
| wasm32 build | `cargo build -p pqcore-hash -p pqcore-math -p pqcore-module --target wasm32-unknown-unknown --release` | pass |
| Cortex-M build | same for `thumbv7em-none-eabihf` | pass |
| Big-endian compile | `cargo build -p pqcore-hash -p pqcore-math --target s390x-unknown-linux-gnu --release` | pass (compile only) |
| Size budgets | `scripts/check-size.sh` | pass: riscv32imac `.text` hash 37,017/38,912 B, math 5,838/8,192 B, drbg 1,904/4,096 B, mlkem 15,551/20,480 B, entropy 1,029/4,096 B, mlkem-simd 2,304/8,192 B, module 60,898/65,536 B |
| Stack measurement | `scripts/check-stack.sh` | pass: ML-KEM worst-case stack 40,960 B (<= 40 KiB) against the 64 KiB normative embedded budget |
| Stack measurement (ML-DSA) | `scripts/check-stack-riscv32.sh` | pass (2026-12-23 historical): ML-DSA-87 verify RV32IMAC high-water 46,228 B (down from 116,484 B), within 64 KiB. Current pqfirmware shim matrix (2026-12-27/30): ML-DSA-87 verify 16,276 B RV32 / 16,520 B RV64; all measured RV32/RV64 ops fit 64 KiB. |
| Kani (math) | `cargo kani -p pqcore-math` | pass: 9/9 harnesses (Barrett bounds/congruence, NTT roundtrip, ML-KEM field ops, compress/decompress identity, strict 12-bit decode range check, CBD centering at eta 2, lenient 12-bit multiply, compression bounds) |
| Kani (hash) | `cargo kani -p pqcore-hash` | pass: 6/6 harnesses (sponge rates, padding/squeeze positions, named and unknown rate names, invalid rate rejection) |
| Kani (ct) | `cargo kani -p pqcore-ct` | pass: 8/8 harnesses (equality/wide masks, less-than mask, selects, boolean masks, `eq_bytes`, FO selection, full-byte-range selection) |
| Kani (secret) | `cargo kani -p pqcore-secret` | pass: 3/3 harnesses (byte and word volatile zeroization, secret equality) |
| Kani (ML-DSA) | `cargo kani -p pqcore-mldsa` | pass: 28/28 harnesses (rounding reconstruction/centering, hint and high-bit bounds, packing roundtrips and error paths, eta bounds, mask unpacking bounds, modular arithmetic bounds, codec length rejection) |
| Kani (SLH-DSA) | `cargo kani -p pqcore-slhdsa` | pass: 16/16 harnesses (base2b width/mask and nibble extraction, low-mask, big-endian byte conversion roundtrip, ceil-div rounding, address layout/field roundtrip and type-change tail clearing, WOTS message digits and checksum encoding, XMSS out-of-range leaf rejection, FORS height/index rejection and leaf success, hypertree length rejection, keygen entropy-length rejection, FIPS 205 parameter derivations) |
| Kani (HQC) | `cargo kani -p pqcore-hqc -Z stubbing` | pass: 5/5 harnesses (monomial multiply rotates, truncation bounds, rotate involution, exact support weight, length validation never panics) |
| Kani (FN-DSA) | `cargo kani -p pqcore-fndsa` | pass: 2/2 harnesses (`modq` roundtrip, rounding shift error bound) |
| Kani (LMS) | `cargo kani -p pqcore-lms --features signing` | pass: 4/4 harnesses (LM-OTS digits in range, checksum no overflow, level counter never wraps, HSS signature length never overflows); a default-feature run verifies 3/3 because the level-counter harness needs the `signing` feature |
| Kani (XMSS) | `cargo kani -p pqcore-xmss` | pass: 3/3 harnesses (WOTS length formula, index bytes represent every index, XMSS^MT index split reconstructs) |
| Miri | `scripts/check-miri.sh` | pass: 9/9 steps in 2,425 s (40m25s) total with no `--skip`; every selected test function executed, loops scaled under `cfg(miri)`, strict provenance. Longest steps: hash 696 s, ML-DSA 566 s, math-kernel 394 s. CI runs one job per step (`PQCORE_MIRI_STEP`) |
| ctgrind | `scripts/check-ctgrind.sh` | pass (last recorded): 45 scenarios x debug/release (90 Valgrind runs, no secret-dependent branches); `verification/ct` now defines 46 scenarios |
| CT counts | `scripts/check-ct-counts.sh` | pass: 21 gated scenarios with identical Ir/Bc/Bi across secret classes; 4 recorded but not gated (`mldsa-expand-mask`, `mldsa-keygen`, `mldsa-sign`, `mldsa-verify`); dynamic evidence, not a proof |
| Timing (informational) | `cargo run --release --bin timing --manifest-path verification/ct/Cargo.toml --locked` | run completed; the harness enforces no threshold. Recorded runs observed single-digit `|t|` values (an earlier three-scenario run reported `|t| < 1`) for primitives, SHA3-256, ML-KEM-512 decapsulation, and ML-DSA NTT/rounding/packing; noisy, not a proof |
| C header | `scripts/check-headers.sh` | pass: cbindgen diff, C11 smoke, C++17 include |
| C ABI smoke | `scripts/check-ffi-smoke.sh` | pass: link/run |
| Registry | `cargo run -p xtask -- registry-check` | pass: 40 algorithms, generated table fresh |
| Dependency edges | `cargo run -p xtask -- deps` | pass: 32 crates |
| Hardware lint | `cargo run -p xtask -- hw-lint` | pass |
| SBOM | `cargo run -p xtask -- sbom --check` | pass: `sbom/pqcore.spdx` fresh |
| Reproducible build | `scripts/check-reproducible.sh` | pass: two clean FFI builds hash identically |
| Supply chain | `cargo-deny check` | pass: advisories, bans, licenses, sources |
| Fuzz targets | `cargo check --manifest-path verification/fuzz/Cargo.toml --locked` | pass |

## Stack evidence

`verification/stack` bisects a host thread stack for ML-KEM
(`scripts/check-stack.sh`). `verification/stack-riscv32` is a `no_std`
RV32IMAC probe that paints its stack region, runs one ML-DSA-87 verification
of ACVP sigVer tcId 63 under `qemu-system-riscv32 -machine virt`, and scans
the paint to report the high-water mark. It uses the firmware profile
(`opt-level = "z"`, LTO, `panic = "abort"`).

| Operation | Before | After |
| --- | ---: | ---: |
| ML-DSA-87 verify | 116,484 B (2026-12-23 pre-reduction) | 46,228 B (2026-12-23 post-streaming); current shim matrix 16,276 B RV32 / 16,520 B RV64 (2026-12-30) |
| Control build (no verify) | 20 B | 20 B |

The 64 KiB normative budget is the target; the 48 KiB ML-DSA goal is the
acceptance threshold.

Exact command: `scripts/check-stack-riscv32.sh`. Equivalently, from
`verification/stack-riscv32`:

```bash
cargo build --release --offline
qemu-system-riscv32 -machine virt -bios none \
  -kernel target/riscv32imac-unknown-none-elf/release/pqcore-stack-riscv32 \
  -nographic -monitor none
```

These are measured operational upper bounds for one build and toolchain, not
exact frame sizes, and they are not timing or side-channel claims. The number
includes the probe's own frames (public-key and signature copies and UART
printing); the control build skips the verification and its unused copies are
optimized away, so the verify figure is conservative for the library call
chain.

### RV32IMAC operation matrix and reductions

The same probe now has one Cargo feature per operation, and
`scripts/measure-stack-riscv32-matrix.sh` builds and runs each one under
`qemu-system-riscv32 -machine virt`. Each operation re-paints the unused stack
below the current frame before running, so the reported number is that
operation's high-water (plus the probe frames), not the maximum over several
operations.

Two reductions landed in this branch:

- **ML-DSA**: `A` is expanded entry by entry in keygen and signing (the pattern
  verification already used) instead of being materialised as
  `[Poly; MAX_MATRIX]`, and the work vectors (`SignWork`,
  `SignAttemptWork`, the keygen vectors and `encode_keypair`'s `t1`/`t0`) are
  sized by the parameter set's own `K`/`L`. Signing re-expands `A` per attempt,
  which trades hash work for stack.
- **HQC**: the portable `mul` dispatches on the public vector length to one
  monomorphized instantiation per parameter set, so the word buffers and the
  Karatsuba workspace are sized for the running set instead of HQC-256. The
  instantiation is `#[inline(never)]`: when LLVM inlines it, it merges the
  three arms back into one frame sized for the largest set and the saving
  disappears. A single-word `n <= 64` arm keeps the bounded Kani proofs
  executable without reintroducing a largest-set fallback buffer.
- **SLH-DSA**: signing retains its redundant recompute-and-compare fault
  check, but the redundant signature buffer is now allocated by each concrete
  parameter-set signing method in `lib.rs` as `[0_u8; $sig]` and passed into
  `engine::sign`, then zeroized by the caller. Previously `engine::sign`
  allocated `[0_u8; MAX_SIGNATURE]` (49,856 B, the 256f size) for every set.
  For SLH-DSA-128f (17,088 B signature) this removes 32,768 B from the signing
  stack frame; larger sets pay only their own signature size. The
  fault-injection test still drives a fault in the second pass and checks that
  no signature is released.

| Operation | Before | After | Saving |
| --- | ---: | ---: | ---: |
| ML-DSA-44 keygen | 112,256 | 32,608 | 79,648 |
| ML-DSA-44 sign | 219,008 | 93,808 | 125,200 |
| ML-DSA-65 keygen | 114,368 | 45,984 | 68,384 |
| ML-DSA-65 sign | 223,232 | 129,776 | 93,456 |
| ML-DSA-87 keygen | 115,872 | 59,776 | 56,096 |
| ML-DSA-87 sign | 226,240 | 171,696 | 54,544 |
| ML-DSA-87 verify | 46,244 | 46,244 | 0 |
| SLH-DSA-128f sign | 24,228 | 24,228 | 0 (no change in this probe table) |
| HQC-128 keygen | 98,952 | 53,620 | 45,332 |
| HQC-128 decaps | 167,172 | 122,228 | 44,944 |
| HQC-256 decaps | 199,476 | 199,444 | 0 (layout noise) |
| FN-DSA-512 keygen | 299,640 | (superseded by workspace refactor) | see 2026-12-30 update above: 20,356 B RV32 / 20,928 B RV64 (shim matrix) |
| FN-DSA-512 sign | 180,688 | (superseded) | 19,964 B RV32 / 18,536 B RV64 (shim matrix) |
| FN-DSA-1024 keygen | 301,576 | (superseded by workspace refactor) | 28,148 B RV32 / 28,720 B RV64 (shim matrix) |
| FN-DSA-1024 sign | 290,576 | (superseded) | 29,180 B RV32 / 26,168 B RV64 (shim matrix) |

Notes:

- Rows marked no change were not edited. The 16-32 B differences seen in
  earlier runs of unchanged HQC rows are code-layout noise between builds.
- The SLH-DSA-128f probe row above predates the per-set redundant-buffer
  change and is not the full firmware signing measurement. Firmware
  measurements before that change recorded SLH-DSA-128f signing at 95,016 B
  (RV32) / 95,824 B (RV64); the per-set buffer removes the 32,768 B
  `MAX_SIGNATURE` excess for 128f. Reliable full-call-chain stack figures are
  the firmware measurements in `pqfirmware`, not this probe table.
- FN-DSA rows above are pre-2026-12-27 probe values. The 2026-12-27 refactor
  moved FN-DSA keygen to caller-owned `KeygenWorkspace` (and ML-KEM to
  caller-owned `MlKem*Workspace`s); pqfirmware leases static BSS workspaces.
  Current measured shim-matrix values are listed in the 2026-12-30 update above.

## Kani harness tally

Verified with Kani 0.68.0 on 2026-12-21 (HQC with `-Z stubbing`).
"Intractable" counts harnesses removed or not attempted because a bounded
model checker cannot finish them; none remain in the tree.

| Crate | Harnesses | Verified | Intractable |
| --- | ---: | ---: | ---: |
| `pqcore-math` | 9 | 9 | 0 |
| `pqcore-hash` | 6 | 6 | 0 |
| `pqcore-ct` | 8 | 8 | 0 |
| `pqcore-secret` | 3 | 3 | 0 |
| `pqcore-mldsa` | 28 | 28 | 0 |
| `pqcore-slhdsa` | 16 | 16 | 0 |
| `pqcore-hqc` | 5 | 5 | 0 |
| `pqcore-fndsa` | 2 | 2 | 0 |
| `pqcore-lms` | 4 | 4 | 0 |
| `pqcore-xmss` | 3 | 3 | 0 |
| **Total** | **84** | **84** | **0** |

`pqcore-hqc` previously removed three harnesses as intractable within 300 s
each (Hadamard self-inverse at 128 points, duplicated-RM roundtrip, 128-way peak
search); the five that remain verify. The `pqcore-lms` level-counter harness
is compiled only with the `signing` feature, so the default run covers 83 of
the 84 harnesses.

## Functional evidence

- **FIPS 202**: the host-only `pqcore-vectors` harness validates all 57
  checked-in records (36 NIST examples, 12 byte-aligned vectors, and 9 SHAKE
  truncation vectors), executing every one through the owned hash and an
  independent oracle. SHA-2 and HMAC also pass published KATs and differential
  checks against `sha2`/`sha3` oracles.
- **ML-KEM**: 3000/3000 Dart `pqcrypto` KAT records pass byte-for-byte for
  ML-KEM-512/768/1024 (key generation, deterministic encapsulation, valid
  decapsulation, and implicit rejection for `ct_n`); 240 ACVP-style cases
  pass (75 keyGen, 75 encapsulation, 30 decapsulation, 30 encapsulation-key
  checks, and 30 decapsulation-key checks); and 1698/1698 Wycheproof cases
  pass (300 keygen, 399 encaps, 483 decaps, 516 rejected-shape cases). All
  corpus files match their SHA-256 pins. The Dart corpus is not a NIST ACVP
  session.
- **ML-DSA**: ML-DSA-44/65/87 pass the first-record Dart FIPS 204 KAT checks,
  615/615 Dart `pqcrypto` ACVP-style cases (75 keyGen, 360 sigGen, 180
  sigVer), and 1138/1138 Wycheproof cases (284 sign_seed, 217 sign_noseed, 595
  verify, 42 rejected-shape cases), including external/internal interfaces,
  `externalMu`, all 12 pre-hash OIDs, hedged signing, and the FIPS 204 norm
  bound check. All corpus files match their SHA-256 pins. Module keygen with
  pairwise consistency, sign, verify, and three ML-DSA CASTs are wired in the
  boundary; registry rows remain `draft`.
- **Hash KATs and differentials**: SHA-2, all six FIPS 202 functions, and
  HMAC-SHA256/512 against published values; SHA-256 against `pqcore-ref` and
  the independent `sha2` crate; SHA3-256 against `sha3`; SHAKE against an
  independent oracle implementation. The full FIPS 202 count above executes
  every checked-in vector, including bit-level messages and truncated outputs.
- **HMAC_DRBG**: KAT generated independently with Python `hmac`/`hashlib`,
  plus reseed, additional-input, limit, and zeroize tests.
- **Module**: lifecycle tests, 21 CASTs (SHA-2, all FIPS 202 variants,
  HMAC-SHA256, HMAC_DRBG, ML-KEM-512/768/1024, ML-DSA-44/65/87), ML-KEM and
  ML-DSA services, key-generation pairwise consistency tests, and
  integrity/error latching. Every service returns `NonApproved` because every
  registry row is `draft`.
- **Entropy**: health-test, conditioning, fail-latched checked-adapter,
  mock QRNG transport (status before/after reads, short/oversize/error reads),
  Android/iOS/Windows callback, mixed-source, and module-boundary DRBG seeding
  tests. No physical entropy source was available.
- **SIMD**: eight lane-structured backends (ML-KEM, ML-DSA, SLH-DSA, Keccak,
  HQC, FN-DSA, LMS, XMSS) are bit-identical to their portable kernels over
  deterministic edge inputs, corpus-derived polynomials, and sampling paths,
  with end-to-end tests for ML-KEM, ML-DSA, SLH-DSA, and the HQC-128 KEM entry
  points. No speed measurement is claimed.
- **HQC**: 300 checked-in KAT records (100 per parameter set, release-only
  suites), intermediate-value oracles, roundtrip, tamper/implicit rejection,
  validation, and pairwise consistency tests; the HQC hardware boundary and
  the lane backend are differentially tested against the portable kernel.
- **SLH-DSA**: all 12 FIPS 205 sets, pure and HashSLH-DSA, with the full NIST
  ACVP sample corpus (1,248 cases) exercised by `pqcore-vectors`.

## Not verified

| Item | Reason |
| --- | --- |
| Big-endian execution | No qemu-s390x in this environment; compile only |
| aarch64 execution | Cross-checked only; no aarch64 hardware or emulator run |
| Windows execution | Callback adapter is tested on Linux; no Windows host build |
| Android/iOS execution | Callback plumbing only; no device or JNI/Swift integration |
| ID Quantique QRNG / TRNG hardware | Mock transports only; no silicon or vendor driver |
| NIST ACVP sessions | No ACVP certificate for any algorithm; local corpora are Dart `pqcrypto`, Wycheproof, or NIST ACVP sample files, not a validated session |
| SLH-DSA behavior | Implemented for all 12 FIPS 205 parameter sets; full NIST ACVP sample corpus passes locally; not validated or certified |
| LMS/XMSS behavior | Implemented for all SP 800-208 sets; verification is the approved-software-service candidate, key generation/signing are non-approved development features. Not validated or certified |
| Full-workspace Miri | Documented subset only; full vector corpora and rejection loops are outside budget |
| Manual disassembly review | Completed 2026-12-21 for commit `c91eeef`: x86_64 full harness plus host cross corpus, and aarch64/thumbv7em/riscv32imac cross corpus covering the newer crates; one HQC codegen branch found and fixed; static review, not a proof |
| Timing proof | None; the Welch harness is informational and ctgrind is dynamic evidence for exercised inputs only |
| SP 800-90B entropy validation | No laboratory measurement |
| SIMD speedup or side-channel claims | Instruction counts are recorded in `docs/BENCHMARKS.md`, but no speedup is claimed and no leakage analysis exists |
| Signed releases | Not produced |
| Silicon/FPGA behavior | No hardware |
| FIPS validation | No laboratory, certificate, or CMVP review |

## Claim summary

474 executed workspace tests (0 failures, 3 release-only HQC KAT suites
ignored) plus the release-only SLH-DSA vector and hardware-adapter corpora and
the HQC KATs, 84 Kani harnesses verified across ten crates (including 16
SLH-DSA harnesses and 7 ML-KEM kernel proofs in `pqcore-math`), a Miri
kernel/metadata subset, 90 ctgrind runs, 21 gated Callgrind count comparisons,
informational timing statistics, 3000 ML-KEM KAT records, 240 ACVP-style
ML-KEM cases, 1698 ML-KEM Wycheproof cases, 615 ML-DSA ACVP-style cases, and
1138 ML-DSA Wycheproof cases pass in this environment, together with the
header, ABI, registry,
dependency, SBOM, and supply-chain gates re-run in this pass (portability,
size, stack, clippy, rustdoc, and reproducible-build results are recorded in
the gate table). The HQC and SLH-DSA corpora are checked in and consumed by
their suites; no NIST validation exists for either. The workspace is a tested
implementation foundation, not a validated cryptographic module.

## 2026-12-24 update (this session)

- P2-10 (owner decision): HashSLH-DSA `hash_sign`/`hash_verify` enforce FIPS 205 pre-hash strength at the boundary; explicit `*_allow_weak_prehash` variants retained for NIST ACVP vector conformance only. SLH-DSA tests passed (27 tests, 0 failed) after the change.
- PERF-2 prerequisite: `Sha256`/`Sha512` implement `Clone` for state snapshotting; full seeded `PK.seed` block caching across SLH-DSA kernel calls remains unwired (API/threading change).
- PERF-1 factual: WOTS `pk_gen`/`sign`/`pk_from_signature` already use `wots_chain_batch`; XMSS/FORS/HT still use per-node hash calls. No full ACVP/differential rerun performed in this session.
- Added `docs/CRATESIO.md` and `docs/DEVELOPERS.md` (publishing/support strategy and integration guide). No new certification/validation claim.
