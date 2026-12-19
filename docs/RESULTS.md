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
| cbindgen | 0.29.4 |
| cargo-deny | 0.22.3 |

## Gates

| Gate | Command | Result |
| --- | --- | --- |
| Format | `cargo fmt --all -- --check` | pass |
| Lint | `cargo clippy --workspace --all-targets --locked -- -D warnings` | pass |
| Tests | `cargo test --workspace --all-targets --locked` | pass: 129 tests |
| Doc tests | `cargo test --workspace --doc --locked` | pass: 0 doctests defined |
| Docs | `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --locked` | pass |
| `no_std` RISC-V | `scripts/check-no-std.sh` | pass: 20 crates |
| aarch64 | `cargo check --workspace --all-targets --target aarch64-unknown-linux-gnu --locked` | pass (cross-check, not executed) |
| wasm32 build | `cargo build -p pqcore-hash -p pqcore-math -p pqcore-module --target wasm32-unknown-unknown --release` | pass |
| Cortex-M build | same for `thumbv7em-none-eabihf` | pass |
| Big-endian compile | `cargo build -p pqcore-hash -p pqcore-math --target s390x-unknown-linux-gnu --release` | pass (compile only) |
| Size budgets | `scripts/check-size.sh` | pass: hash 19304/20480 B, math 5740/8192 B, module 17946/24576 B |
| Kani (math) | `cargo kani -p pqcore-math` | pass: 6/6 harnesses (Barrett bounds/congruence, field ops, lenient 12-bit multiply, compress/decompress bounds, NTT roundtrip) |
| Kani (hash) | `cargo kani -p pqcore-hash` | pass: 6/6 harnesses (sponge rates, padding/squeeze positions, named and unknown rate names, invalid rate rejection) |
| C header | `scripts/check-headers.sh` | pass: cbindgen diff, C11 smoke, C++17 include |
| C ABI smoke | `scripts/check-ffi-smoke.sh` | pass: link/run |
| Registry | `cargo run -p xtask -- registry-check` | pass: 36 algorithms, generated table fresh |
| Dependency edges | `cargo run -p xtask -- deps` | pass: 24 crates |
| Hardware lint | `cargo run -p xtask -- hw-lint` | pass |
| Supply chain | `cargo-deny check` | pass: advisories, bans, licenses, sources |
| Fuzz targets | `cargo check --manifest-path verification/fuzz/Cargo.toml --locked` | pass |

## Functional evidence

- **FIPS 202**: the host-only `pqcore-vectors` harness validates all 36 NIST
  example records, executes the 12 byte-aligned records and the 9 SHAKE
  truncation records (33 executed vectors), and reports
  `skipped_non_byte_messages = 24` for bit-aligned messages the byte-oriented
  sponge API cannot execute. Independent oracle cross-checks agree.
- **ML-KEM**: 3000/3000 Dart `pqcrypto` KAT records pass byte-for-byte for
  ML-KEM-512/768/1024 (key generation, deterministic encapsulation, valid
  decapsulation, and implicit rejection for `ct_n`), and 240 ACVP-style cases
  pass: 75 keyGen, 75 encapsulation, 30 decapsulation, 30 encapsulation-key
  checks, and 30 decapsulation-key checks. All four ACVP files match their
  SHA-256 pins. This is a copied Dart corpus, not a NIST ACVP session.
- **Hash KATs and differentials**: SHA-2, all six FIPS 202 functions, and
  HMAC-SHA256/512 against published values; SHA-256 against `pqcore-ref` and
  the independent `sha2` crate; SHA3-256 against `sha3`; SHAKE against an
  independent oracle implementation.
- **HMAC_DRBG**: KAT generated independently with Python `hmac`/`hashlib`,
  plus reseed, additional-input, limit, and zeroize tests.
- **Module**: lifecycle tests, 13 CASTs (SHA-2, all FIPS 202 variants,
  HMAC-SHA256, HMAC_DRBG, ML-KEM-512/768/1024), ML-KEM services, and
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
| NIST ACVP sessions | No ACVP certificate for any algorithm; local corpus is Dart-sourced |
| ML-DSA/SLH-DSA/LMS/XMSS behavior | Not implemented; typed `Unsupported` stubs |
| Pairwise consistency tests | Not implemented despite ML-KEM key generation |
| SP 800-90B entropy validation | No laboratory measurement |
| Miri | Not run in this pass |
| Dynamic timing tests, ctgrind | Not run; see `verification/ct` |
| Wycheproof | No vector files loaded |
| SIMD speedup or side-channel claims | No benchmark or leakage analysis |
| SBOM, signed releases | Not produced |
| Silicon/FPGA behavior | No hardware |
| FIPS validation | No laboratory, certificate, or CMVP review |

## Claim summary

129 tests, 12 Kani harnesses, 3000 ML-KEM KAT records, 240 ACVP-style ML-KEM
cases, and 33 executed FIPS 202 corpus vectors pass in this environment,
together with the portability, size, header, ABI, registry, dependency, and
supply-chain gates. The workspace is a tested implementation foundation, not a
validated cryptographic module.
