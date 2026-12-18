# Results

Evidence produced in this environment. Nothing here is a validation or
certification result.

## Environment

| Item | Value |
| --- | --- |
| Host | x86_64 Linux |
| Rust | 1.100.0 (pinned) |
| Targets verified | `x86_64-unknown-linux-gnu`, `riscv32imac-unknown-none-elf`, `wasm32-unknown-unknown` (build), `thumbv7em-none-eabihf` (build), `s390x-unknown-linux-gnu` (big-endian build only) |
| Kani | 0.68.0 |
| cbindgen | 0.29.4 |
| cargo-deny | 0.22.3 |

## Gates

| Gate | Command | Result |
| --- | --- | --- |
| Format | `cargo fmt --all -- --check` | pass |
| Lint | `cargo clippy --workspace --all-targets --locked -- -D warnings` | pass |
| Tests | `cargo test --workspace --all-targets --locked` | pass: 64 tests |
| Doc tests | `cargo test --workspace --doc --locked` | pass |
| Docs | `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --locked` | pass |
| `no_std` RISC-V | `scripts/check-no-std.sh` | pass: 18 crates |
| wasm32 build | `cargo build -p pqcore-hash -p pqcore-math -p pqcore-module --target wasm32-unknown-unknown --release` | pass |
| Cortex-M build | same for `thumbv7em-none-eabihf` | pass |
| Big-endian compile | `cargo build -p pqcore-hash -p pqcore-math --target s390x-unknown-linux-gnu --release` | pass (compile only) |
| Size budgets | `scripts/check-size.sh` | pass: hash 15848/20480 B, math 1206/4096 B, module 4289/8192 B |
| Kani (math) | `cargo kani -p pqcore-math` | pass: 2/2 (`Barrett` reduction bounds and congruence; NTT roundtrip and residue bounds) |
| Kani (hash) | `cargo kani -p pqcore-hash` | pass: 1/1 (accepted sponge rates are bounded and 8-byte aligned) |
| C header | `scripts/check-headers.sh` | pass: cbindgen diff, C11 smoke, C++17 include |
| C ABI smoke | `scripts/check-ffi-smoke.sh` | pass: link/run |
| Registry | `cargo run -p xtask -- registry-check` | pass: 34 algorithms, generated table fresh |
| Dependency edges | `cargo run -p xtask -- deps` | pass: 22 crates |
| Hardware lint | `cargo run -p xtask -- hw-lint` | pass |
| Supply chain | `cargo-deny check` | pass: advisories, bans, licenses, sources |
| Fuzz targets | `cargo check --manifest-path verification/fuzz/Cargo.toml --locked` | pass |

## Functional evidence

- Hash KATs for SHA-256, SHA-512, SHA3-256, SHA3-512, SHAKE128, SHAKE256, and
  HMAC-SHA256/512.
- Differential testing of SHA-256 against `pqcore-ref` (literal transcription)
  and the independent `sha2` crate, and of SHA3-256 against `sha3`, over a
  48-case deterministic corpus.
- HMAC_DRBG KAT generated independently with Python `hmac`/`hashlib`, plus
  reseed, additional-input, limit, and zeroize tests.
- Module lifecycle tests: services require `Operational`, integrity failure
  latches `Error`, CASTs gate finalization, DRBG zeroize requires
  re-instantiation.
- Exhaustive bounded power-loss tests for the reserve-burn-commit index in the
  sibling `pqfoundry` repository, not here.

## Not verified

| Item | Reason |
| --- | --- |
| Big-endian execution | No qemu-s390x in this environment; compile only |
| ACVP vectors | No corpora committed; all registry rows are draft |
| ML-KEM/ML-DSA/SLH-DSA/LMS/XMSS behavior | Not implemented; typed `Unsupported` stubs |
| Miri | Not run in this pass |
| Dynamic timing tests, ctgrind | Not run; see `verification/ct` |
| Wycheproof | No vector files loaded |
| SBOM, signed releases | Not produced |
| Silicon/FPGA behavior | No hardware |
| FIPS validation | No laboratory, certificate, or CMVP review |

## Claim summary

64 tests, 3 Kani harnesses, and the portability/size/header/ABI gates pass in
this environment. The workspace is a tested foundation scaffold, not a
validated cryptographic module.
