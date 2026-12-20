# Results

Evidence produced in this environment. Nothing here is a validation or
certification result.

## Environment

| Item | Value |
| --- | --- |
| Host | x86_64 Linux |
| Rust | 1.100.0 (pinned) |
| Targets verified | `x86_64-unknown-linux-gnu` (executed), `riscv32imac-unknown-none-elf` (build), `aarch64-unknown-linux-gnu` (workspace check), `wasm32-unknown-unknown` (build), `thumbv7em-none-eabihf` (build), `s390x-unknown-linux-gnu` (big-endian compile only) |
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
| Tests | `cargo test --workspace --all-targets --locked` | pass: 174 tests |
| Doc tests | `cargo test --workspace --doc --locked` | pass: 0 doctests defined |
| Docs | `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --locked` | pass |
| `no_std` RISC-V | `scripts/check-no-std.sh` | pass: 20 crates |
| aarch64 | `cargo check --workspace --all-targets --target aarch64-unknown-linux-gnu --locked` | pass (cross-check, not executed) |
| wasm32 build | `cargo build -p pqcore-hash -p pqcore-math -p pqcore-module --target wasm32-unknown-unknown --release` | pass |
| Cortex-M build | same for `thumbv7em-none-eabihf` | pass |
| Big-endian compile | `cargo build -p pqcore-hash -p pqcore-math --target s390x-unknown-linux-gnu --release` | pass (compile only) |
| Size budgets | `scripts/check-size.sh` | pass: hash 29978/32768 B, math 5890/8192 B, module 33243/40960 B; drbg/mlkem/entropy/simd within budgets |
| Stack measurement | `scripts/check-stack.sh` | pass: ML-KEM worst-case stack <= 40 KiB |
| Kani (math) | `cargo kani -p pqcore-math` | pass: 9/9 harnesses (Barrett bounds/congruence, NTT roundtrip, ML-KEM field ops, compress/decompress identity, strict 12-bit decode range check, CBD centering at eta 2, lenient 12-bit multiply, compression bounds) |
| Kani (hash) | `cargo kani -p pqcore-hash` | pass: 6/6 harnesses (sponge rates, padding/squeeze positions, named and unknown rate names, invalid rate rejection) |
| Kani (ct) | `cargo kani -p pqcore-ct` | pass: 8/8 harnesses (equality/wide masks, less-than mask, selects, boolean masks, `eq_bytes`, FO selection, full-byte-range selection) |
| Kani (secret) | `cargo kani -p pqcore-secret` | pass: 3/3 harnesses (byte and word volatile zeroization, secret equality) |
| Kani (ML-DSA) | `cargo kani -p pqcore-mldsa` | pass: 28/28 harnesses (rounding reconstruction/centering, hint and high-bit bounds, packing roundtrips and error paths, eta bounds, mask unpacking bounds, modular arithmetic bounds, codec length rejection) |
| Miri | `scripts/check-miri.sh` | pass: documented subset (ct/secret/types/DRBG/registry/hash, selected math kernels, entropy, ML-KEM validation, ML-DSA rounding/sampling/packing and metadata, module lifecycle) with strict provenance |
| ctgrind | `scripts/check-ctgrind.sh` | pass: 31 scenarios x debug/release (62 Valgrind runs, no secret-dependent branches) |
| CT counts | `scripts/check-ct-counts.sh` | pass: 10 gated scenarios with identical Ir/Bc/Bi across secret classes; 4 recorded but not gated (`mldsa-expand-mask`, `mldsa-keygen`, `mldsa-sign`, `mldsa-verify`); dynamic evidence, not a proof |
| Timing (informational) | `cargo run --release --bin timing --manifest-path verification/ct/Cargo.toml --locked` | run completed; the harness enforces no threshold. Recorded runs observed single-digit `|t|` values (an earlier three-scenario run reported `|t| < 1`) for primitives, SHA3-256, ML-KEM-512 decapsulation, and ML-DSA NTT/rounding/packing; noisy, not a proof |
| C header | `scripts/check-headers.sh` | pass: cbindgen diff, C11 smoke, C++17 include |
| C ABI smoke | `scripts/check-ffi-smoke.sh` | pass: link/run |
| Registry | `cargo run -p xtask -- registry-check` | pass: 40 algorithms, generated table fresh |
| Dependency edges | `cargo run -p xtask -- deps` | pass: 24 crates |
| Hardware lint | `cargo run -p xtask -- hw-lint` | pass |
| SBOM | `cargo run -p xtask -- sbom --check` | pass: `sbom/pqcore.spdx` fresh |
| Reproducible build | `scripts/check-reproducible.sh` | pass: two clean FFI builds hash identically |
| Supply chain | `cargo-deny check` | pass: advisories, bans, licenses, sources |
| Fuzz targets | `cargo check --manifest-path verification/fuzz/Cargo.toml --locked` | pass |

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
- **Module**: lifecycle tests, 20 CASTs (SHA-2, all FIPS 202 variants,
  HMAC-SHA256, HMAC_DRBG, ML-KEM-512/768/1024, ML-DSA-44/65/87), ML-KEM and
  ML-DSA services, key-generation pairwise consistency tests, and
  integrity/error latching. Every service returns `NonApproved` because every
  registry row is `draft`.
- **Entropy**: health-test, conditioning, fail-latched checked-adapter,
  mock QRNG transport (status before/after reads, short/oversize/error reads),
  Android/iOS/Windows callback, mixed-source, and module-boundary DRBG seeding
  tests. No physical entropy source was available.
- **SIMD**: the lane-structured ML-KEM backend is bit-identical to the
  portable kernel over deterministic edge inputs, corpus-derived polynomials,
  CBD sampling, and accumulated products. No speed measurement was made.

## Not verified

| Item | Reason |
| --- | --- |
| Big-endian execution | No qemu-s390x in this environment; compile only |
| aarch64 execution | Cross-checked only; no aarch64 hardware or emulator run |
| Windows execution | Callback adapter is tested on Linux; no Windows host build |
| Android/iOS execution | Callback plumbing only; no device or JNI/Swift integration |
| ID Quantique QRNG / TRNG hardware | Mock transports only; no silicon or vendor driver |
| NIST ACVP sessions | No ACVP certificate for any algorithm; local corpora are Dart/Wycheproof sourced |
| SLH-DSA behavior | Implemented for all 12 FIPS 205 parameter sets; full NIST ACVP sample corpus passes locally; not validated or certified |
| LMS/XMSS behavior | Not implemented; typed `Unsupported` stubs |
| Full-workspace Miri | Documented subset only; full vector corpora and rejection loops are outside budget |
| Manual disassembly review | Completed 2026-12-20 for commit `9c24c30`: x86_64 full harness plus aarch64/thumbv7em/riscv32imac cross corpus; static review, not a proof |
| Timing proof | None; the Welch harness is informational and ctgrind is dynamic evidence for exercised inputs only |
| SP 800-90B entropy validation | No laboratory measurement |
| SIMD speedup or side-channel claims | No benchmark or leakage analysis |
| Signed releases | Not produced |
| Silicon/FPGA behavior | No hardware |
| FIPS validation | No laboratory, certificate, or CMVP review |

## Claim summary

174 tests, 54 Kani harnesses (including 7 ML-KEM kernel proofs in `pqcore-math`), a Miri kernel/metadata subset, 62
ctgrind runs, 10 gated Callgrind count comparisons, informational timing
statistics, 3000 ML-KEM KAT records, 240
ACVP-style ML-KEM cases, 1698 ML-KEM Wycheproof cases, 615 ML-DSA
ACVP-style cases, and 1138 ML-DSA Wycheproof cases pass in this environment,
together with the portability, size, stack, header, ABI, registry,
dependency, SBOM, reproducible-build, and supply-chain gates. The workspace is
a tested implementation foundation, not a validated cryptographic module.
