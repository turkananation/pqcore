# PQ stack integration roadmap

Status: **planning only.** This document contains no code, no evidence of
validation, and no security, performance, or certification claim. It plans how
`pqcore`, `pqverify`, `pqforge_hal`, `pqfoundry`, and a future `pqfirmware`
repository fit together. Nothing here is implemented unless it is explicitly
described as present in a surveyed repository.

Author: PQCore documentation session (integration planning). Survey date:
2026-12-21. Workspace: `/home/turkananation/Projects/Rust/pqcore` (other
repositories were read in place, never modified).

Markers used throughout:

| Marker | Meaning |
| --- | --- |
| **[HW]** | Requires real hardware (FPGA board, board bring-up). |
| **[SILICON]** | Requires fabricated silicon, a PDK, an ATE setup, or foundry access. |
| **[LAB]** | Requires a side-channel / fault-injection laboratory and equipment. |
| **[DECISION]** | Requires an owner decision before work can start. |
| **[EXTERNAL]** | Requires an external body (certification, validation, CAVP). |

---

## 0. Surveyed repositories

### 0.1 Method

Every repository listed below was read directly: READMEs, `Cargo.toml`
workspaces, `include/*.h` C headers, `docs/` architecture and interface-control
documents, Kani harness locations, scripts, CI workflows, `CHANGELOG.md`,
`CODEOWNERS`, and git history. No build was executed for this document. Facts
are attributed to the repository that states them.

Search for `pqfirmware` covered all of `/home/turkananation/Projects`,
including `Dart`, `Kotlin`, `Lab`, `Python`, `Rust`, `StudioProjects`, and `Web`,
case-insensitively, with no depth limit. The only matches were the two
`pqcore` bare-metal example directories described in section 0.6. There is no
`pqfirmware` repository, crate, or package anywhere in the workspace.

### 0.2 pqcore

| Field | Value |
| --- | --- |
| Path | `/home/turkananation/Projects/Rust/pqcore` |
| Language | Rust, edition 2024, pinned toolchain (`rust-toolchain.toml`), workspace `rust-version = "1.100"`, resolver 3 |
| Purpose | Pure-Rust post-quantum cryptography workspace with a single cryptographic boundary (`pqcore-module`), platform adapters, algorithm crates, SIMD/backend crates, hardware kernel seam, C ABI, tools, and registry pipeline. |
| Current interfaces | C ABI v1 (`include/pqcore.h`, 75 exported functions including the stateful-verification exports and the 12-set SLH-DSA keygen/sign/verify surface; 13 at the M0 survey; `pqcore_abi_version`); module lifecycle, SHA-256 / SHA3-256 / DRBG, and ML-KEM/ML-DSA/SLH-DSA services over FFI; internal `Operational` typestate services for all hashes, HMAC, ML-KEM, ML-DSA, and SLH-DSA; `KernelAccelerator` / `NttKernel` hardware seam in `pqcore-hw-backend`; `Entropy` trait; `StateStore` scaffold for stateful signatures. |
| License | Apache-2.0 (README: provisional; decision D-P1 remains open) |
| Maturity | Active development, many commits. 34 workspace members (33 crates plus `xtask`). Registry has 40 algorithms, all rows `draft`. 474 workspace tests reported, 84 Kani harnesses verified across ten crates, 45 ctgrind scenarios, 21 gated Callgrind scenarios, Miri all-step pass (9 steps, 40m25s), Wycheproof corpora, SLH-DSA ACVP sample corpus, HQC KATs. Size budgets pass (`pqcore-hash` .text 37,017 B against the recalibrated 38,912 B cap). No RTL, no co-simulation harness, no masked implementation. |
| Build/test | `cargo fmt`, `clippy -D warnings`, `cargo test --workspace --all-targets`, doc tests, `cargo doc -D warnings`, `scripts/check-{no-std,no-alloc,unsafe,hygiene,size,headers,ffi-smoke,miri,ctgrind,ct-counts,portability,stack,reproducible}.sh`, `cargo run -p xtask -- {registry-check,deps,hw-lint,trace,verify}`, Kani per crate. Release profile uses `panic = "abort"`, fat LTO, overflow checks. |
| Key docs | `README.md`, `PQCORE_SCAFFOLD.md` (authoritative requirements), `docs/REQUIREMENTS.md`, `docs/hw/KERNEL_SPEC.md`, `docs/ZEROIZATION.md`, `docs/CT_REVIEW.md`, `docs/trades/0001-hardware-route.md`, `hw/{golden,rtl,cosim}/README.md`, `verification/evidence/README.md`. |

Facts that matter for integration:

- `pqcore-module` is the only place that exposes cryptographic services; all
  registry rows are `draft`, and every service indicator is currently
  `NonApproved`.
- The FFI exports only lifecycle, integrity, self-test, DRBG, SHA-256, random
  bytes, reseed, zeroize, and last-error functions. ML-KEM and ML-DSA services
  exist behind the module typestate but are **not** exported through the C ABI
  yet.
- `pqcore-hw-backend` defines hardware-boundary modules for NTT, ML-KEM,
  ML-DSA, SLH-DSA, Keccak, HQC, and FN-DSA (the README describes six;
  `fndsa.rs` is also present in source). `KernelRepresentation::Masked` is
  reserved and always rejected with `Unsupported`; only `Plain` is
  implemented.
- `hw/rtl` is empty of RTL. `hw/cosim` has no harness. `hw/golden` contains
  `keccak_f1600.txt` and `ntt_toy.txt` generated from the Rust model.
- The hardware ladder in `PQCORE_SCAFFOLD.md` section 9 requires co-simulation
  against an existing open RTL block before any hand-written RTL, then owned
  Keccak-f and NTT, then a `HwBackend`/`SoftBackend` differential swap.
- `sbom/pqcore.spdx` exists (SPDX-2.3, generated by xtask, fixed timestamp
  `1970-01-01T00:00:00Z`), and `scripts/check-reproducible.sh` compares two
  clean release builds of `libpqcore_ffi.a` by SHA-256.

### 0.3 pqverify

| Field | Value |
| --- | --- |
| Path | `/home/turkananation/Projects/Rust/pqverify` |
| Language | Rust, edition 2024, `rust-version = "1.100"` |
| Purpose | Golden-model reference primitives and verification orchestration for the verification stack. Four crates: `pqverify-primitives`, `pqverify-core`, `pqverify-acvp`, `pqverify-ffi`. |
| Current interfaces | C ABI v1 (`include/pqverify.h`, 8 exported functions: `pqverify_abi_version`, engine create/destroy/reset/push/finish/digest, `pqverify_sha3_256`). Value types: 8-byte `pqverify_error_t`, 40-byte `pqverify_checkpoint_t` (`u16 stage`, `u16 reserved0`, `u32 sequence`, 32-byte digest), 120-byte `pqverify_summary_t`. ACVP/KAT JSON ingestion on the host. |
| License | Apache-2.0 only |
| Maturity | Single commit `f81aa73` ("initial pqverify foundry-grade scaffold"), version 0.1.0. Four crates. 70 tests (31 primitives + 19 core + 14 ACVP + 6 FFI), 11 Kani harnesses (5 primitives + 6 core), 4 deterministic fuzz-smoke tests plus optional cargo-fuzz targets, size budgets met (primitives 12,090 B / 16,384 B; core 2,079 B / 8,192 B). Verilator and cocotb examples are compilable integration examples, **not** simulator proof harnesses bound to a specific RTL model. |
| Build/test | Same gate family as pqcore: fmt, clippy, tests, docs, ACVP feature matrix, RISC-V `no_std` build, `scripts/check-{no-alloc,unsafe,hygiene,size,headers,ffi-smoke}.sh`, cargo-deny, Kani 0.68.0 (CBMC 6.11.0), cbindgen 0.29.4 header diff. |
| Key docs | `README.md`, `docs/assurance.md`, `docs/review-checklist.md`, crate `REVIEW.md` files. |

What pqverify actually provides: SHA-3/SHAKE, ML-KEM/ML-DSA NTT and sampling
reference logic; a canonical 12-byte frame header and chained SHA3-256
transcript; a checkpoint comparison session with first-mismatch latching; a
bounded five-family ACVP envelope parser with ML-KEM/ML-DSA primitive adapters;
and the C ABI above. It is explicitly **not** full ML-KEM/ML-DSA/SLH-DSA
key generation, encapsulation, signing, or verification, and it makes no FIPS
203/204/205 conformance claim.

### 0.4 pqforge_hal

| Field | Value |
| --- | --- |
| Path | `/home/turkananation/Projects/Rust/pqforge_hal` |
| Language | Rust, edition 2024, `rust-version = "1.100"` |
| Purpose | Zero-copy PQC accelerator runtime and hybrid failover SDK for the PQForge accelerator, with a stable C ABI. Five crates: `pqforge-hal-regs`, `pqforge-hal-mmio`, `pqforge-hal-core`, `pqforge-hal-transport`, `pqforge-hal-ffi`. |
| Current interfaces | C ABI v1 (`include/pqforge_hal.h`, 12 exported functions). Accelerator handle is an opaque `uint64_t` (generation in bits 63..32, slot in 31..0; 16 live handles). 8-byte `pqforge_error_t`, 32-byte descriptor, 16-byte completion, 16-byte capabilities. Memory-mapped register contract at base `0x3000_0000`, 64 KiB. Frame v1 (big-endian, magic `0x5046`, CRC-32C, payload ≤ 4096). Descriptor opcodes: 1 `NttMlKem`, 2 `InttMlKem`, 3 `NttMlDsa`, 4 `InttMlDsa`, 16 `Sha3_256`, 17 `Shake128`, 18 `Shake256`. |
| License | Apache-2.0 |
| Maturity | Single commit `8d9171c`, version 0.1.0. 50 tests across five crates (11 regs, 5 mmio, 15 core, 13 transport, 6 FFI), 5 Kani harnesses for ring and failover, C header diff and C11/C++17 smoke. Contains a deterministic **non-cryptographic** simulated accelerator and simulated Caravel registers; no silicon/FPGA/Caravel bring-up validation. |
| Build/test | fmt, clippy, workspace tests, doc tests, docs, `scripts/check-{no-std,no-alloc,unsafe,hygiene,size,headers,ffi-smoke}.sh`, cargo-deny, `cargo kani -p pqforge-hal-core`, fuzz check. `scripts/check.sh` runs the local gates. |
| Key docs | `README.md`, `docs/architecture.md`, `docs/interface-control.md`, `docs/assurance.md`, `docs/requirements.md`, `docs/verification-matrix.md`, `docs/threat-model.md`, `docs/hazard-log.md`, `docs/safety-case.md`, ADRs 0001–0003. |

### 0.5 pqfoundry

| Field | Value |
| --- | --- |
| Path | `/home/turkananation/Projects/Rust/pqfoundry` |
| Language | Rust, edition 2024, `rust-version = "1.100"` |
| Purpose | Threshold-governed PQC silicon provisioning: device identity, PUF/OTP lifecycle, durable signing index, CSR template, custody ceremony, audit chain. Four crates: `pqfoundry-wire`, `pqfoundry-device`, `pqfoundry-ceremony`, `pqfoundry-ffi`. |
| Current interfaces | C ABI v1 (`include/pqfoundry.h`, 11 exported functions). Opaque `uint64_t` ceremony handle with the same generation/slot encoding and 16-handle table. 8-byte `pqfoundry_error_t`; 116-byte approval, 4-byte quorum policy, 36-byte ceremony outcome, 2-pointer verifier callback. Wire frame v1 (big-endian, magic `0x5044`, 52-byte overhead + payload ≤ 1024, epoch/sequence, 32-byte opaque auth tag, CRC-32C). |
| License | Apache-2.0 |
| Maturity | Single commit `2b74e26`, version 0.1.0. 57 tests (19 wire, 15 device, 16 ceremony, 7 FFI), 4 Kani harnesses (3 replay window, 1 index non-reuse). PUF and OTP are software doubles; no silicon characterization, no ML-DSA implementation, no threshold signing, no public-CA interoperability. |
| Build/test | fmt, clippy, workspace tests, doc tests, docs, `scripts/check-{no-std,no-alloc,unsafe,hygiene,size,headers,ffi-smoke}.sh`, cargo-deny, `cargo kani -p pqfoundry-wire` and `-p pqfoundry-device`, fuzz check. |
| Key docs | `README.md`, `docs/architecture.md`, `docs/interface-control.md`, `docs/assurance.md`, `docs/requirements.md`, `docs/verification-matrix.md`, `docs/threat-model.md`, `docs/hazard-log.md`, `docs/safety-case.md`, ADRs 0001–0003. |

### 0.6 pqfirmware: not present

No `pqfirmware` repository exists in the workspace. The only firmware-named
artifacts are two standalone Rust examples inside pqcore:

- `packaging/baremetal/riscv32imac-firmware/` — a minimal RV32IMAC firmware
  example using `pqcore-platform-baremetal`. It has `_start` assembly, a
  linker script, a placeholder LFSR "entropy" callback that is explicitly
  **not** a hardware RNG, an embedded image plus expected SHA-256 digest, and
  calls to integrity check, self-tests, DRBG instantiation, finalize, and
  `random_bytes`. Build-only: no board or QEMU in the environment.
- `packaging/baremetal/thumbv7em-firmware/` — the same pattern for
  `thumbv7em-none-eabihf`.

Those examples are not a firmware product, have no HAL or foundry dependency,
and are outside the pqcore workspace. Section 3 treats `pqfirmware` strictly as
reserved design space.

### 0.7 Cross-repository facts

| Fact | pqcore | pqverify | pqforge_hal | pqfoundry |
| --- | --- | --- | --- | --- |
| Version | 0.1.0 | 0.1.0 | 0.1.0 | 0.1.0 |
| C ABI version | 1 | 1 | 1 | 1 |
| Toolchain pin | Rust 1.100 | Rust 1.100 | Rust 1.100 | Rust 1.100 |
| cbindgen | 0.29.4 | 0.29.4 | 0.29.4 | 0.29.4 |
| Kani | 0.68.0 | 0.68.0 | 0.68.0 | 0.68.0 |
| License | Apache-2.0 (provisional) | Apache-2.0 | Apache-2.0 | Apache-2.0 |
| Header | `pqcore.h` | `pqverify.h` | `pqforge_hal.h` | `pqfoundry.h` |
| CODEOWNERS | none committed | `* @turkananation` | `* @turkananation` | `* @turkananation` |
| SBOM committed | yes (`sbom/pqcore.spdx`) | no | no | no |
| Reproducible-build check | yes (`check-reproducible.sh`) | no | no | no |

The shared toolchain, cbindgen, and Kani pins are a real integration asset:
the four repositories speak the same Rust generation and the same header
generator today. They are separate workspaces with separate lockfiles and no
shared dependency.

---

## 1. Layer model and trust boundaries

### 1.1 Layer model

```text
L7  Host / ATE / cloud / Dart FFI consumers
    (Dart pqforge, pqforgehsm, ATE scripts; C callers through the *_ffi headers)
    |
    |  C ABI: pqfoundry.h, pqforge_hal.h, pqcore.h, pqverify.h
    v
L6  Provisioning and custody: pqfoundry
    ceremony | quorum | policy | audit chain | wire replay/rollback | PUF/OTP/index
    |
    v
L5  Accelerator runtime: pqforge_hal
    FFI | descriptor ring | completion | faults/failover | MMIO | UART/SPI/PCIe
    |
    v
L4  Device firmware: pqfirmware  (RESERVED - no repository exists)
    boot | key slots | secure counter | entropy | command loop | attestation
    |
    v
L3  Cryptographic module: pqcore
    pqcore-module boundary | algorithms | DRBG | platform adapters | pqcore-ffi
    |
    v
L2  Kernel seam and golden model
    pqcore-hw-backend (KernelAccelerator, Plain/Masked seam)
    pqverify (golden primitives, checkpoint transcript, ACVP/KAT harness)
    |
    v
L1  Accelerator RTL / Caravel SoC / FPGA / ASIC
    PQForge CSR + mailbox + instruction RAM + shared I/O + key vault
    |
    v
L0  Silicon, OTP/eFuse, PUF, TRNG/QRNG, physical package
```

Two directions exist and must not be confused:

- **Control path (downward):** host/ATE → foundry ceremony → HAL descriptor →
  firmware → pqcore module → kernel seam → accelerator registers.
- **Evidence path (upward):** accelerator observations → pqverify checkpoints
  and transcripts → evidence manifest → review and release decisions.

The evidence path never feeds keys or control back into the device. The control
path never treats device-reported evidence as trusted until it is verified.

### 1.2 Layer responsibilities

| Layer | Owning repository | What it owns | What it must not own |
| --- | --- | --- | --- |
| L7 Host | Dart `pqforge`/`pqforgehsm`, ATE scripts, customer C | UI, orchestration, ceremony initiation, reporting | Raw long-term keys, FIPS claims |
| L6 Provisioning | `pqfoundry` | Ceremony policy, quorum, transcript/audit, wire replay/rollback, PUF/OTP/index doubles and contracts | Cryptographic algorithm implementations, accelerator register access |
| L5 Runtime | `pqforge_hal` | Descriptor/completion contract, ring, faults/failover, MMIO, transport framing, key-vault strobe | Key generation, PUF behavior, cryptographic correctness |
| L4 Firmware | `pqfirmware` (reserved) | Boot, command dispatch, key slots, secure counters, entropy plumbing, attestation assembly | Approval of cryptographic services, reimplementation of pqcore algorithms |
| L3 Module | `pqcore` | Cryptographic boundary, services, CASTs/PCTs, DRBG, zeroization, FFI | Persistent identity, OTP, hardware register map |
| L2 Evidence | `pqverify` + `pqcore-hw-backend` | Golden model, checkpoint transcripts, ACVP/KAT harness, kernel seam contracts | Production key handling, accelerator control |
| L1 Hardware | PQForge RTL / Caravel | Datapath, registers, key vault, IRQ | Policy, validation claims |
| L0 Physical | Silicon / OTP / PUF / TRNG | One-way state, physical identity, entropy | Software-visible trust |

### 1.3 Trust boundaries

| ID | Boundary | Untrusted side | Trusted side | Current enforcement | Gap |
| --- | --- | --- | --- | --- | --- |
| TB-1 | C caller → FFI | pointers, lengths, handles | Rust `unsafe` FFI block | Null/length checks, generation-checked handles, one unsafe op per block, C11/C++17 static asserts | pqverify uses a raw pointer handle rather than a generation-checked integer |
| TB-2 | Host → transport wire | frame bytes | HAL frame decoder | Magic, version, kind, reserved, length, CRC-32C validated before payload | CRC is integrity only; there is no authentication in the HAL frame |
| TB-3 | Logic → MMIO | register offsets/values | `pqforge-hal-mmio` | Bounds/alignment checks, volatile 32-bit access, documented unsafe | Hardware is "not trusted to behave"; faults latch |
| TB-4 | Software → hardware | descriptor and shared I/O | accelerator | Key vault is write-only; zeroize is a strobe software cannot confirm | No hardware mechanism to attest zeroization |
| TB-5 | Entropy source → DRBG | platform entropy bytes | `pqcore-module` | Health tests, SHAKE256 conditioning, `Entropy` trait, failure latching | Entropy source quality is platform-assessed; no SP 800-90B validation |
| TB-6 | Provisioning → policy | approvals, attestations, wire frames | `pqfoundry-ceremony` | Distinct-signer quorum, callback verifier, replay window, rollback guard, audit chain | Verifier is supplied by the platform; no attestation format defined |
| TB-7 | RTL/FPGA/silicon → pqverify | observed checkpoints | golden checkpoint | Constant-time digest comparison, first-mismatch latch, chained transcript | No RTL model is bound to the harness; examples only |
| TB-8 | OTP/PUF/key vault | device physical state | firmware/foundry | One-way OTP semantics, reserve-burn-commit, zeroizing PUF secrets | PUF/OTP are doubles; index counter is simulated |
| TB-9 | Fab/ATE environment → device identity | provisioning station | device root of trust | Ceremony approvals, CSR template, audit chain | Placeholder OIDs, no public-CA interoperability, no attested ATE |
| TB-10 | Module boundary → services | caller request | `pqcore-module` typestate | Lifecycle FSM, integrity check, CASTs, PCTs, service indicator | All services NonApproved; no validated module exists |

Boundary rules that the integration must preserve:

1. **No secret in shared I/O.** The HAL shared I/O window is explicitly
   host-visible and must never carry key material. Keys go only through the
   key vault (write-only) or remain inside the module.
2. **Hardware is not trusted to behave.** Every layer validates before it
   mutates or dereferences; faults latch and failover is deterministic.
3. **A rejection is not an implementation.** `KernelRepresentation::Masked`
   returning `Unsupported` means there is no masked implementation, and no
   document may describe it as one.
4. **Evidence does not equal trust.** A checkpoint that matches is evidence of
   equality at that observation point, not proof of RTL equivalence, timing
   equivalence, or side-channel resistance.

### 1.4 pqverify as the evidence and verification spine

pqverify is the only surveyed repository whose purpose is verification
orchestration. The roadmap uses it as the spine because it already defines a
stable observation format (checkpoint pairs → summary + transcript digest) and
a bounded vector harness.

| Evidence class | Produced today by | pqverify role | Not evidence of |
| --- | --- | --- | --- |
| Primitive KATs | pqverify testdata; pqcore corpora | Reference SHA-3/SHAKE, NTT, sampling implementations and ACVP envelope parsing | Algorithm-level KEM/DSA correctness |
| Functional checkpoints | pqverify core session | Compare golden vs observed stage/sequence/digest; latch first mismatch; chain transcript | RTL equivalence without a bound RTL model |
| Bounded proofs | Kani 0.68.0 | 11 harnesses over Keccak round, NTT butterflies, samplers, frame codec, CT digest equality, checkpoint classification, latch, session state, oversize payload | Full algorithm proofs, floating point, cryptographic security |
| Fuzz smoke | deterministic Rust tests; optional cargo-fuzz | Parser and FFI buffer robustness without panics | Coverage or absence of bugs |
| Resource evidence | size scripts | `no_std` RISC-V builds with `.text` budgets | Worst-case stack or timing |
| ABI evidence | cbindgen diff, C/C++/Python smoke | Header/layout/behavior contract | Memory safety outside the documented contract |
| Supply chain | cargo-deny; exact pins | Dependency policy | Build reproducibility (not checked in pqverify) |

The spine rule: **every hardware integration milestone must name the pqverify
artifact that demonstrates its functional claim, or explicitly state that no
such artifact exists yet.** No milestone may claim "RTL matches" from a HAL
simulator run alone.

Planned spine extensions (section 6, M2): bind the existing checkpoint API to
the pqcore `hw/golden` vector format and the HAL descriptor/completion trace, so
one trace record can carry:

```text
kernel_id | operation | input words | expected words | observed words
          | stage | sequence | digest | accelerator_status | hal_frame_seq
```

This is a proposed record shape, not an implemented one.

### 1.5 pqforge_hal as the hardware abstraction layer

The HAL already models the accelerator as a memory-mapped device with a
descriptor ring. The pqcore hardware seam models the same datapath as kernel
traits. The mapping is direct and is the strongest existing integration point:

| HAL concept (exists) | pqcore-hw-backend concept (exists) | Status |
| --- | --- | --- |
| `Opcode::NttMlKem` / `InttMlKem` (1/2) | `KernelOperation::{NttForward,NttInverse}` via `HwNtt` / `mlkem` boundary | Both sides exist; no adapter between them |
| `Opcode::NttMlDsa` / `InttMlDsa` (3/4) | ML-DSA NTT boundary (`mldsa.rs`) | Both sides exist; no adapter |
| `Opcode::Sha3_256` (16) | `keccak.rs` permutation/sponge boundary | Both sides exist; no adapter |
| `Opcode::Shake128` / `Shake256` (17/18) | `keccak.rs` sponge boundary | Both sides exist; no adapter |
| Shared I/O window (32 KiB, offsets) | `&mut [u32]` kernel values | Alignment/length contract must be defined |
| Descriptor `key_handle` (0 = none) | Key material is inside `pqcore-secret` / module | No key-handle contract exists across the two |
| `IO :: STATUS :: FAULT`, sticky faults | `Result<(), Error>` typed failures | Error translation not defined |
| Key-vault `ZEROIZE` strobe | `zeroize_volatile` inside pqcore | No cross-boundary confirmation path |
| `KernelRepresentation` (pqcore only) | `Masked` reserved and rejected | HAL has no representation field; must not imply masking |
| Simulated Caravel accelerator | No RTL | Simulation only, non-cryptographic |

What the HAL does **not** yet have: real PCIe/SPI/UART timing guarantees, DMA
coherency, OS buffer pinning, silicon bring-up, or a cryptographic engine. Its
simulated engine exercises contracts, not algorithms.

### 1.6 pqfoundry as the silicon/tooling flow

`pqfoundry` is a provisioning and custody layer, not a PDK or EDA flow. It
currently provides:

- `pqfoundry-wire`: frame codec, CRC-32C, replay window, rollback guard, opaque
  32-byte auth-tag contract.
- `pqfoundry-device`: PUF enrollment lifecycle (double), OTP double with unary
  bit encoding, durable reserve-burn-commit index manager, CSR template,
  provisioning state machine.
- `pqfoundry-ceremony`: canonical transcript, t-of-n distinct-signer quorum,
  policy, coordinator, SHA3-256 audit chain.
- `pqfoundry-ffi`: C ABI with generation-checked handles and a verifier
  callback.

The SIM → FPGA → ASIC tiers in this roadmap are **integration targets for the
accelerator and firmware**, with pqfoundry supplying identity, keys, and audit
state at each tier. `pqfoundry` itself contains no synthesis, place-and-route,
FPGA, PDK, or ATE artifacts. Any statement that it does would be false.

### 1.7 What is deliberately outside this model

- No claim that any layer is FIPS 140-3 validated. pqcore is *designed to be
  submitted*; no certificate exists; all registry rows are `draft`.
- No claim that the accelerator is a validated cryptographic module. A
  hardware module, if validated, is a separate module with its own boundary.
- No claim that pqverify proves RTL or timing equivalence.
- No claim of side-channel resistance from `subtle`, ctgrind, Callgrind counts,
  masking seams, or simulation.
- No claim that pqfoundry's PUF/OTP behavior is silicon behavior.
- No speedup, area, power, or throughput number is asserted anywhere in this
  document.

---

## 2. Interfaces and data contracts

### 2.1 ABI conventions that already exist

All four C ABIs share the same shape:

- `extern "C"` functions, `#[repr(C)]` value types, and a `*_abi_version()`
  function returning a `u32` (all return 1 today).
- Explicit reserved/padding fields; Rust compile-time size/offset assertions
  mirrored by C `_Static_assert`s or C11/C++17 smoke compilation.
- Headers generated by cbindgen 0.29.4 and diffed in CI; checked-in headers are
  the source of truth for C consumers.
- An 8-byte error struct `{ int32_t code; uint32_t detail; }` returned by value
  (HAL, foundry) or as the return value (pqcore), or passed separately
  (pqverify's `int32_t` return plus optional `pqverify_error_t *`).
- Opaque handles: `uint64_t` for pqcore, HAL, and foundry; a pointer to an
  incomplete struct for pqverify.
- No panic may unwind across the boundary; pqcore release builds use
  `panic = "abort"` and `packaging/checks/check-ffi-abi.sh` verifies that the
  release artifact was compiled with it.

### 2.2 The four ABI surfaces

| | pqcore | pqverify | pqforge_hal | pqfoundry |
| --- | --- | --- | --- | --- |
| Header | `include/pqcore.h` | `include/pqverify.h` | `include/pqforge_hal.h` | `include/pqfoundry.h` |
| Version function | `pqcore_abi_version` | `pqverify_abi_version` | `pqforge_hal_abi_version` | `pqfoundry_abi_version` |
| ABI value | 1 | 1 | 1 | 1 |
| Exported functions | 75 | 8 | 12 | 11 |
| Handle | `pqcore_module_t` (`uint64_t`) | `pqverify_engine_t *` | `pqforge_accelerator_t` (`uint64_t`) | `pqfoundry_ceremony_t` (`uint64_t`) |
| Handle table | generation-checked | opaque pointer | 16 live, generation-checked | 16 live, generation-checked |
| Error type | `pqcore_error_t` (8 B) | `pqverify_error_t` (8 B) | `pqforge_error_t` (8 B) | `pqfoundry_error_t` (8 B) |
| Service result | `pqcore_service_output_t` (8 B) | summary (120 B) | completion (16 B) | ceremony outcome (36 B) |
| Largest value type | 8 B | 120 B | 32 B descriptor | 116 B approval |
| Length type | `u32` | `uintptr_t` for SHA3 input; `u32` outcomes | `u32` | `u32` |

Concrete exported surface today:

- pqcore: create/destroy/state/integrity_check/self_test/instantiate_drbg/
  finalize/declare_entropy_source/sha256/random_bytes/reseed/zeroize/last_error
  + abi_version, plus ML-KEM-512/768/1024 keygen/encaps/decaps and
  ML-DSA-44/65/87 keygen/sign/verify (M1).
- pqverify: create/destroy/reset/push/finish/digest/sha3_256 + abi_version.
- pqforge_hal: create/destroy/capabilities/status/submit/ring_push/ring_pop/
  ring_len/zeroize/shared_io_write/shared_io_read + abi_version.
- pqfoundry: ceremony_create/destroy/begin/state/transcript_digest/submit/
  finalize/policy/audit_verify/audit_digest + abi_version.

**Integration gap A (closed in M1):** pqcore's module exposed ML-KEM and
ML-DSA services in Rust while the M0 C ABI exported none of them. The M1 work
added all eighteen operations plus the entropy-source declaration, with
generated headers, layout asserts, ABI tests, C smoke coverage, and a fuzz
target. Every service still reports `NonApproved`.

**Integration gap B:** pqverify's `pqverify_sha3_256` takes `uintptr_t` for the
input length while every other length in the four ABIs is `u32`. A firmware
shim must not truncate silently.

**Integration gap C:** there is no shared handle type or shared key-handle
space between the HAL and pqcore.

### 2.3 Error model

Each ABI has its own stable numbering. The numbers collide semantically, which
is the single most dangerous integration detail in this survey.

| Value | pqcore | pqverify | pqforge_hal | pqfoundry |
| ---: | --- | --- | --- | --- |
| 0 | OK | OK | OK | OK |
| -1 | INVALID_ARGUMENT | INVALID_ARGUMENT | INVALID_ARGUMENT | INVALID_ARGUMENT |
| -2 | INVALID_LENGTH | INVALID_STATE | INVALID_STATE | INVALID_STATE |
| -3 | OUT_OF_RANGE | — | — | — |
| -4 | OVERFLOW | LENGTH_MISMATCH | LENGTH_MISMATCH | LENGTH_MISMATCH |
| -5 | UNSUPPORTED | OUT_OF_RANGE | OUT_OF_RANGE | OUT_OF_RANGE |
| -6 | NOT_INITIALIZED | OVERFLOW | OVERFLOW | OVERFLOW |
| -7 | INVALID_STATE | SAMPLING_EXHAUSTED | — | AUTHENTICATION_FAILED |
| -8 | SELF_TEST_FAILED | — | — | REPLAY_DETECTED |
| -9 | INTEGRITY_FAILED | — | — | ROLLBACK_DETECTED |
| -10 | ENTROPY_FAILURE | — | — | QUORUM_NOT_MET |
| -11 | AUTHENTICATION_FAILED | — | — | INDEX_EXHAUSTED |
| -12 | INTERNAL | — | — | POLICY_DENIED |
| -13 | — | — | — | INTERRUPTED |
| -16 | — | UNSUPPORTED | UNSUPPORTED | UNSUPPORTED |
| -18 | — | INTERNAL | INTERNAL | INTERNAL |

For example, `-5` means `UNSUPPORTED` in pqcore but `OUT_OF_RANGE` in the other
three; `-7` means `INVALID_STATE` in pqcore, `SAMPLING_EXHAUSTED` in pqverify,
and `AUTHENTICATION_FAILED` in pqfoundry.

Contract rules for integration:

1. **Never translate by number.** Translate by semantic class at the boundary
   and keep each ABI's native codes unchanged.
2. **Never renumber an existing status.** Each repo's interface-control
   document already forbids it.
3. Canonical classes for a shared mapping document: `OK`, `INVALID_ARGUMENT`,
   `INVALID_STATE`, `LENGTH`, `RANGE`, `OVERFLOW`, `UNSUPPORTED`,
   `UNAUTHENTICATED`, `REPLAY`, `ROLLBACK`, `POLICY`, `EXHAUSTED`,
   `INTERRUPTED`, `ENTROPY`, `SELF_TEST`, `INTEGRITY`, `INTERNAL`.
4. `detail` values are diagnostic only and must never be parsed for control
   flow or logged with secrets.
5. A mapping function must be exhaustive over the source enum and covered by a
   table-driven test for every native code.

### 2.4 Command and response buffers

**HAL descriptor (32 bytes, 8 words):**

| Word | Field | Rule |
| ---: | --- | --- |
| 0 | sequence | starts at 1, +1 per accepted descriptor |
| 1 | opcode (low 16) / flags (high 16) | opcodes 1–4, 16–18; flags LAST 0, IRQ 1 |
| 2 | input_len | ≤ 32768 |
| 3 | output_len | ≤ 32768 |
| 4 | input_addr | shared-I/O byte offset, 4-byte aligned |
| 5 | output_addr | shared-I/O byte offset, 4-byte aligned |
| 6 | key_handle | 0 = no key |
| 7 | reserved | must be 0 |

**HAL completion (16 bytes, 4 words):** sequence, status (0 success, else
stable negative status), output_len (0 on failure), reserved 0.

**HAL frame:** big-endian magic `0x5046`, version 1, kind, sequence (4),
payload length (2), reserved 0 (2), payload ≤ 4096, CRC-32C (4).

**Foundry wire frame:** big-endian magic `0x5044`, version 1, kind (request 1,
response 2, attestation 3, approval 4, error 5), epoch (4, non-zero), sequence
(4, non-zero), payload length (2), reserved 0 (2), 32-byte auth tag, payload
≤ 1024, CRC-32C (4). The CRC is not authentication; the tag contract is opaque
and no ML-DSA implementation exists in that repository.

**pqverify checkpoint (40 bytes):** stage `u16`, reserved 0 `u16`, sequence
`u32`, digest `[u8; 32]`. **Summary (120 bytes):** pair count, mismatch flag and
kind, mismatch index, expected/observed stage and sequence, expected/observed
digest, transcript digest.

**pqcore:** error 8 bytes; service output 8 bytes (`indicator u8`, reserved 3,
written `u32`). Integrity check consumes an image plus a 32-byte expected
SHA-256 digest. DRBG instantiation needs at least 48 seed bytes (32 entropy +
16 nonce); reseed needs at least 32.

**Proposed composition for a firmware command (not implemented):**

```text
transport frame (HAL frame v1, CRC-32C)
  └── descriptor (32 B)  → shared I/O input
  └── completion (16 B)  ← shared I/O output
        └── on MODULE opcode: pqcore module call
              ├── pqcore_error_t (8 B)
              └── pqcore_service_output_t (8 B)
        └── on PROVISION opcode: foundry wire exchange
              └── ceremony handle + outcome (36 B)
        └── on VERIFY opcode: pqverify checkpoint pair / summary
```

This composition is a design proposal. No opcode for a module, provision, or
verify operation exists in the HAL today; the HAL's current opcode space stops
at kernel/hash operations 1–4 and 16–18.

### 2.5 Memory ownership and lifetime

Rules to adopt across the stack:

1. Every buffer is caller-allocated and caller-owned. The callee borrows it for
   the duration of the call only and never retains a pointer.
2. Output buffers are written only after validation succeeds, except for the
   documented error path where the callee scrubs a partially written output
   before returning an error (pqcore already does this for DRBG, entropy,
   module random bytes, and failed ML-DSA signing).
3. A callee never frees memory it did not allocate. The no-heap rule holds for
   all `no_std` crates; `std` host crates may allocate internally but never
   return ownership of heap memory across the ABI.
4. Handles are caller-owned and destroyed exactly once. HAL and foundry detect
   use-after-destroy through generation counters; pqverify's pointer handle is
   documented UB if used after `pqverify_engine_destroy`.
5. Lengths are checked before any pointer dereference; null is rejected unless
   the documented zero-length rule applies.
6. No callback may re-enter the same handle. pqfoundry's verifier callback is
   the only callback in the four ABIs, and it receives an opaque context.

### 2.6 Zeroization across the boundary

| Layer | Mechanism today | Who clears | Evidence |
| --- | --- | --- | --- |
| pqcore secrets | `pqcore-secret::SecretBytes<N>`, volatile writes + `SeqCst` fence, RAII scrub wrappers, zeroize on Drop | pqcore | `docs/ZEROIZATION.md`, Miri, unit tests |
| pqcore module | DRBG zeroize on failure/drop; `pqcore_module_zeroize` service | pqcore | module tests |
| pqcore FFI outputs | Output slices scrubbed on documented failure paths | pqcore | FFI tests |
| HAL key vault | Write-only 4 KiB window; `ZEROIZE` strobe; software cannot confirm | Hardware request | HAL registers/MMIO tests only |
| HAL secrets | `zeroize`/`ZeroizeOnDrop` in `pqforge-hal-core` | HAL | HAL tests |
| Foundry PUF secrets | `Zeroizing` | foundry | foundry tests |
| pqverify secrets | `SecretBytes<N>` in primitives | pqverify | pqverify tests |
| C caller | **Nothing automatic** | Caller | Must be documented per API |

Cross-boundary contract (proposed, extending existing behavior):

- The callee zeroizes all internal secret state before return, including
  early-error paths.
- The callee never zeroizes caller-owned input buffers; the caller owns them.
- The callee scrubs caller-owned output buffers on failure when the API
  documents it.
- The caller must treat every buffer that held a key, seed, nonce, or private
  polynomial as secret and scrub it after use.
- A hardware zeroize strobe is a request, not a confirmation. Firmware must
  report it as "requested", never "completed", unless a hardware status bit
  says otherwise, and no such bit is documented today.
- Zeroization cannot clear register copies, spill slots, caches, or DMA
  remnants; those residuals are listed in `docs/ZEROIZATION.md` and must be
  repeated in any hardware threat model.

### 2.7 Key storage and key handles

| Store | Where | Form today | Limits |
| --- | --- | --- | --- |
| pqcore module | process memory | DRBG state only; no persistent key store | Keys do not survive a module destroy |
| HAL key vault | accelerator MMIO `0xE000`, 4 KiB | Write-only key material; descriptor `key_handle u32` | Software cannot read back; zeroize unconfirmable |
| Foundry device | simulated PUF + OTP | PUF response lifecycle, OTP unary index, CSR template | Doubles, not silicon |
| Firmware | does not exist | Reserved | Must define slots, lifetimes, and counter binding |

Proposed key-handle contract (for M1, not implemented):

- `key_handle` is a 32-bit value: slot index, generation, and key class. Zero
  remains "no key".
- A key is loaded into the vault by a provisioning command, never through
  shared I/O or the mailbox payload.
- Handles are valid only within an epoch. A device reset or ceremony finalize
  invalidates them.
- The firmware key table is fixed-capacity, statically allocated, and
  generation-checked, mirroring the HAL and foundry handle pattern.
- Key bytes never appear in logs, error details, attestation payloads, or
  panic messages.
- Long-term identity keys belong to the provisioning root (PUF-derived,
  OTP-anchored). Ephemeral ML-KEM/ML-DSA keys belong to the module and are
  zeroized on drop.

### 2.8 Secure counters for stateful signatures

Stateful hash-based signatures reuse is catastrophic, and SP 800-208 expects
the private key and index to live in hardware. The surveyed pieces are:

- `pqcore-lms`/`pqcore-xmss`: verification scaffolds, the `StateStore` trait
  from `pqcore-types`, and a `Journal`/`HssSigner` scaffold in
  `pqcore-lms/src/state.rs`. The requirements table records `PQC-STH-001..003`
  as scaffolded with no production software signer, and `PQC-ALG-005` keeps
  software signing out of the stateful trait because index safety is a
  hardware concern.
- `pqfoundry-device`: `IndexManager::reserve` durably advances the counter
  before returning the previous value; commit, burn, abort, and power loss all
  consume it; it can never decrement. `RollbackGuard` holds monotonic epoch and
  firmware-version floors. OTP is simulated as unary burned bits.
- `pqforge_hal`: no counter register is documented in the 64 KiB map.
- `pqfirmware`: absent.

Contract to design in M1/M4:

1. The counter lives in one-way storage (OTP/eFuse) or a dedicated monotonic
   counter in hardware, never in RAM or a filesystem that can be rolled back.
2. Reserve before use; burn on every path (success, failure, abort, power
   loss, watchdog).
3. The firmware never holds two unreserved indices for the same key.
4. The foundry audit chain records every reservation and burn with the
   ceremony/epoch/sequence.
5. A power-loss test matrix (all cut points) is mandatory before any signing
   path is enabled, mirroring the foundry's exhaustive bounded power-loss
   tests.
6. The index value is never logged in full if it can be linked to a key; log
   the ceremony digest instead.
7. The HAL memory map needs a counter/key-vault binding register or a mailbox
   command for this; neither exists today.

### 2.9 Entropy

- pqcore defines the `Entropy` trait (`fill(&mut [u8]) -> Result<()>`),
  `pqcore-entropy` health tests, SHAKE256 conditioning, and QRNG/TRNG/mobile
  adapters (mock-tested only), and the module has `declare_entropy_source`.
- HAL has no entropy or RNG register in the documented memory map. The
  firmware must bring its own TRNG/QRNG path (SoC peripheral, not the
  accelerator) or the register map needs an ABI change.
- Foundry uses PUF responses as a device-unique seed inside `Zeroizing`.
- The two bare-metal pqcore examples use a placeholder LFSR that is explicitly
  not a hardware RNG.

Contract: firmware supplies an `Entropy` implementation backed by a
health-tested source; the module performs conditioning and DRBG instantiation;
the entropy source declaration is recorded in the module state and the
evidence manifest. No SP 800-90B or 140-3 entropy validation is claimed.

### 2.10 Attestation and measurement

There are three distinct measurement concepts, and they must never be
conflated:

1. **Software integrity measurement (exists):** `pqcore_module_integrity_check`
   streams an image and compares a caller-supplied 32-byte SHA-256 digest. The
   bare-metal examples embed an image and expected digest. This is an
   integrity check with a caller-provided reference, not device attestation.
2. **Provisioning attestation (contract only):** `pqfoundry-wire` has frame
   kind 3 "attestation", a 32-byte opaque auth tag, and a platform verifier
   callback. No attestation statement format, endorsement key, or verifier
   implementation is defined.
3. **RTL/verification evidence (exists in part):** pqverify checkpoints and the
   chained transcript digest record observed RTL state against a golden model.
   This is engineering evidence, not a device identity.

Proposed attestation envelope for M1 (fields only, no algorithm invented):

```text
magic | version | device_id | firmware_measurement (32)
      | configuration_measurement (32) | counter_epoch | counter_value
      | nonce | policy_id | signature_algorithm_id | signature
```

The signature algorithm must be one the pqcore registry actually lists and the
module actually services; today every row is `draft` and every service is
`NonApproved`, so the envelope cannot honestly name an approved algorithm.
Until then, attestation remains a plumbing contract with an explicit
"not implemented" label.

### 2.11 Firmware-facing contract v0 (proposed, not implemented)

```text
Command {
  frame:        HAL frame v1 (magic 0x5046, CRC-32C)
  descriptor:   HAL descriptor (32 B)
  opcode_class: KERNEL | MODULE | PROVISION | VERIFY | DIAG
  input:        shared I/O offset/len, 4-byte aligned, ≤ 32768
  key_handle:   u32 (0 = none)
}

Response {
  completion:   HAL completion (16 B)
  status:       native layer status (never renumbered)
  detail:       diagnostic only
  output:       shared I/O offset/len
  service:      pqcore_service_output_t when opcode_class == MODULE
  evidence:     optional pqverify checkpoint digest / transcript digest
}
```

State machine: `UNPROVISIONED → PROVISIONING → OPERATIONAL → FAULTED →
ZEROIZED`. Transitions require a provisioning ceremony, a cleared fault latch,
and a successful self-test. Only `OPERATIONAL` accepts `MODULE` and `KERNEL`
commands. `PROVISION` is accepted only in `PROVISIONING`. `DIAG` is accepted
only with a debug authorization that is disabled in production builds.

This is a design sketch for discussion; no code exists.

---

## 3. pqfirmware reserved design space

### 3.1 Status

No `pqfirmware` repository exists (section 0.6). Language, build system,
license, ownership, and hardware target are undecided. Everything below is a
planning frame with explicit decisions, not a description of code.

### 3.2 Language and MISRA C++ revision

This design space is reserved for MISRA C++. The relevant revisions:

| Guideline | Base language | Status in this plan |
| --- | --- | --- |
| MISRA C++:2008 | C++03 | Legacy fallback only if a vendor SDK forces C++03/C++11 |
| MISRA C++:2023 | C++17 | **Recommended target**; it is the current MISRA C++ edition and aligns with modern embedded toolchains |
| AUTOSAR C++14 (18-10) | C++14 | Supplementary if the toolchain is C++14 and MISRA C++:2023 cannot be applied |
| MISRA Compliance:2020 | process | Required for deviation records, guideline recategorization, and a compliance claim |
| CERT C++ | C++ | Supplementary secure-coding rules, not a substitute |

Recommendation: **C++17 with MISRA C++:2023**, plus MISRA Compliance:2020 for
the deviation process, plus CERT C++ as supplementary guidance. Confirm the
current MISRA edition at `misra.org.uk` before adoption, and record the exact
revision in the firmware charter. If a hardware vendor SDK requires C++14, the
fallback is AUTOSAR C++14 plus MISRA C++:2008 for the subset both cover, with a
written rationale.

Non-negotiable language rules for the firmware, mirroring the Rust stack:
no exceptions across the HAL boundary, no RTTI, no dynamic allocation after
init, no `goto`, no recursion, fixed loop bounds, no hidden copies of secrets,
and one documented unsafe/pointer operation per scope.

**[DECISION]** C++17 + MISRA C++:2023 vs Rust firmware. The rest of the
software stack is Rust with `#![forbid(unsafe_code)]` logic crates; a C++
firmware creates a second language and a second safety culture. The decision
record must state why.

### 3.3 Static analysis and compliance evidence

Planned evidence set (none exists):

| Evidence | Tool class | Output |
| --- | --- | --- |
| MISRA C++ rule check | Qualified static analyzer (e.g., a MISRA-certified configuration) | Per-rule findings, deviations, justifications |
| Compiler warnings | Clang/GCC with `-Wall -Wextra -Werror` plus `-Wconversion` | Zero-warning build |
| Clang static analyzer | `scan-build` | Reviewed findings |
| CERT C++ checks | `clang-tidy` cert-* checks | Findings and fixes |
| Cyclomatic complexity | Tool or script | Per-function limit |
| Stack usage | `-fstack-usage` plus linker analysis | Worst-case per task, budget check |
| Data-flow / taint | Commercial or open analyzer | Secret-flow report |
| Formal (bounded) | CBMC or Kani-style harness on parsers | Bounded proofs of no overflow/no OOB |
| Fuzz | libFuzzer/AFL++ on the command parser | Corpus and crash-free hours |
| Deviations | MISRA Compliance:2020 form | Every deviation approved and tracked |

The compliance claim must name the guideline revision, the tool and version,
the rule configuration, every deviation, and the unapplied guidelines. "MISRA
compliant" without that record is not a claim.

### 3.3.1 FIPS boundary labeling

Rules for firmware and hardware:

1. The cryptographic boundary is the pqcore module. Firmware is outside it and
   is **not** an approved environment. Every firmware call into the module goes
   through the module's typestate and returns a service indicator.
2. Firmware must never expose an approved service directly to a caller or
   bypass the module to reach an algorithm crate.
3. The words "FIPS 140-3 validated", "FIPS inside", "certified", or
   "compliant" must not appear on firmware, accelerator, board, or product
   material. The permitted phrase is "designed to be submitted for FIPS 140-3
   validation; not validated".
4. If the accelerator ever becomes a separately validated hardware module, it
   gets its own boundary, certificate, and operational-environment list.
   Firmware is then a host/operational environment and must be described as
   such, not as part of the module.
5. Attestation does not create a validation claim.
6. Keys enter and leave only through documented interfaces; no key in logs,
   shared I/O, crash dumps, or attestation payloads.

### 3.4 Deterministic builds

Planned firmware reproducibility rules, modeled on pqcore's reproducible FFI
check and fixed-timestamp SPDX file:

- Pin compiler, linker, libc/newlib, CMake (or equivalent), Python generators,
  and every tool by version and hash.
- `SOURCE_DATE_EPOCH` fixed; no `__DATE__`, `__TIME__`, or path-derived
  version strings.
- `-ffile-prefix-map`, `-fdebug-prefix-map`, `-fmacro-prefix-map` for every
  absolute path.
- Deterministic archive ordering and linker map; content-derived build ID, not
  timestamp/path-derived.
- Two clean builds in different directories must produce identical `sha256`
  for the ELF, the map file, and the release manifest. This is exactly the
  shape of `pqcore/scripts/check-reproducible.sh`.
- A signed release is a separate step from a reproducible build; pqcore
  currently records that signed releases are not done.

### 3.5 Test strategy

| Tier | Environment | Tests | Evidence |
| --- | --- | --- | --- |
| T0 Host SIM | x86_64 host, HAL simulated accelerator | unit, property, fuzz, MISRA/static analysis, command parser, counter power-loss matrix | logs + coverage + analysis report |
| T1 RTL SIM | Verilator/cocotb + pqverify checkpoints | kernel equivalence, register behavior, fault injection of status bits | checkpoint transcript digest, coverage |
| T2 FPGA | FPGA board **[HW]** | boot, entropy, key vault, provisioning ceremony, HIL, timing | bitstream hash, timing report, HIL log |
| T3 ASIC | Silicon/ATE **[SILICON]** | bring-up, PUF/OTP characterization, index monotonicity, package tests | silicon report, ATE log |
| T4 Lab | Side-channel/fault lab **[LAB]** | leakage assessment, fault injection, countermeasure review | lab report |

The firmware test binary must be the same code as production, with test hooks
compiled out of release builds (no debug backdoor in production).

### 3.6 Marriage into HAL and foundry

- Firmware is a HAL **transport peer**: it consumes `pqforge-hal-regs` offsets,
  `pqforge-hal-mmio` access rules, descriptor/completion words, and fault
  semantics. It must not invent a second register map.
- Firmware is a foundry **provisioning agent**: it executes the ceremony's
  device-side steps (PUF enrollment, index reserve/commit, CSR request) over
  the foundry wire frame, with replay/rollback checks.
- Firmware is a pqcore **module host**: it supplies entropy, an integrity
  region, and a platform adapter, and calls only module services.
- Firmware is a pqverify **trace source**: it emits checkpoint digests at
  defined stages so the same evidence format works in SIM, FPGA, and ASIC.

No firmware code exists, so none of these marriages is implemented.

---

## 4. SIM / FPGA / ASIC acceleration paths

### 4.1 Stage model

| Stage | Name | Entry criteria | Exit criteria | Evidence | Marker |
| --- | --- | --- | --- | --- | --- |
| S0 | Specification and golden model | Kernel spec complete; golden vectors generated | Vectors reviewed; kernel interfaces frozen | `docs/hw/KERNEL_SPEC.md`, `hw/golden/*.txt`, pqverify KATs | none |
| S1 | RTL simulation | RTL for one kernel set (Keccak-f, NTT) | Golden vectors pass bit-exactly; HwBackend vs SoftBackend differential pass; coverage reviewed | Verilator log, pqverify checkpoint transcript, coverage report | none |
| S2 | FPGA prototype | S1 exit; FPGA board and toolchain available | Bitstream boots; registers behave; key vault and zeroize strobe observable; HIL tests pass | Bitstream hash, timing report, HIL log | **[HW]** |
| S3 | ASIC flow | S2 exit; PDK and EDA access | Synthesis, DFT, STA clean to declared constraints; ATE vectors generated | QoR report, DFT coverage, ATE vector package | **[SILICON]** |
| S4 | Silicon bring-up | Fabricated die and package | Boot, PUF/OTP characterization, index monotonicity under power loss, register tests | Silicon bring-up report, ATE log | **[SILICON]** |
| S5 | Side-channel and fault evaluation | S4 exit; lab equipment | Leakage assessment and fault campaign executed and reviewed; mitigations tracked | Lab report with negative results | **[LAB]** |

The pqcore scaffold's ladder has five steps (spec, co-simulation against an
existing open RTL block, owned Keccak-f/NTT RTL, backend swap, full
accelerator). S1 in this table combines the scaffold's co-simulation and
backend-swap steps and keeps the scaffold's ordering: prove the vectors against
an existing open RTL block before writing owned RTL.

### 4.2 Simulation first

Simulation is the only tier that can run today, and even it lacks RTL.

- pqcore: `hw/rtl` empty, `hw/cosim` empty, golden vectors only.
- pqverify: Verilator and cocotb examples compile and run against the C ABI,
  but are not bound to an RTL model.
- pqforge_hal: a deterministic non-cryptographic simulated accelerator and
  simulated Caravel registers; no RTL.
- pqfoundry: software doubles for PUF/OTP; no RTL.
- pqfirmware: absent.

The first real simulation milestone (M5) needs an RTL block. The scaffold
suggests starting from an existing open RTL block (for example Adams Bridge) to
prove the golden vectors, then writing owned Keccak-f and NTT RTL.

### 4.3 FPGA prototyping

**[HW]** Requires an FPGA board, a board-support package, a bitstream
toolchain, and a host link that can carry HAL frames. Planned work:

- Map the Caravel-compatible register map onto the FPGA.
- Instantiate the key vault as block RAM with a write-only host path and a
  zeroize strobe.
- Attach a real TRNG/QRNG or a clearly labeled bench entropy source (never a
  placeholder LFSR in any test that claims entropy behavior).
- Run pqfoundry provisioning against the FPGA device agent.
- Run pqverify checkpoint traces over the HAL transport.
- Record timing closure, resource utilization, and bitstream hash.

No FPGA timing, throughput, or resource number is asserted here.

### 4.4 ASIC flow

**[SILICON]** Requires a PDK, EDA licenses, and a foundry shuttle. Planned
work, in order:

1. Synthesize the kernel set and the register file; record area and timing.
2. Insert DFT (scan, JTAG boundary) and generate ATPG vectors.
3. Run equivalence checking between RTL and the synthesized netlist.
4. Generate the ATE vector package from the same golden vectors used in S1.
5. Fabricate, package, bring up, and characterize PUF/OTP.
6. Prove index monotonicity across power loss on real OTP.
7. Run the HAL and foundry ceremony against silicon.

None of this exists, and no schedule or cost is asserted.

### 4.5 HLS versus RTL

pqcore's trade study records four routes:

| Route | Description | Recorded assessment |
| --- | --- | --- |
| A | Hand-written RTL verified against the Rust golden model | Primary route; most reliable, highest effort |
| B | Rust-subset to Verilog (RustHDL/RHDL) | Spike after A on Keccak/NTT; tool maturity and subset mismatch |
| C | LLVM IR to HLS (`rust_hls` + Bambu) | One-kernel experiment only; experimental |
| D | Formal equivalence RTL vs Rust model | Evaluate later; tool choice open |

The roadmap keeps route A as the primary path and treats B/C/D as spikes with
the same golden vectors as the oracle. No route is claimed to work today.

### 4.6 Performance targets and measurement discipline

No performance target is asserted in this document. The measurement frame is:

| Metric | Unit | Where recorded | Gate |
| --- | --- | --- | --- |
| Kernel latency | cycles/operation | RTL sim + silicon | Must be measured, never estimated |
| Kernel throughput | operations/cycle or bytes/cycle | RTL sim + silicon | Same |
| Descriptor round-trip | cycles from ring push to completion | HAL sim + FPGA | Includes transport overhead |
| Software baseline | Callgrind Ir/Bc/Bi | pqcore `docs/BENCHMARKS.md` | Deterministic |
| Wall-clock | median with 95% interval | pqcore `docs/BENCHMARKS.md` | Informational, never gates CI |
| Area | LUT/FF or µm² | Synthesis report | Technology-specific |
| Power/energy | mW, pJ/op | Silicon/lab | Requires measurement |
| Firmware footprint | flash/RAM bytes | Firmware build report | Versus a declared budget |

Rule: a number exists only in a measurement record naming the commit,
toolchain, configuration, and date. Until then, documents say "not measured".
No speedup is claimed by this roadmap.

### 4.7 Side-channel evaluation plan

Pre-silicon (no physical claim):

- Control-flow constant-time review and the existing ctgrind/Callgrind counts
  for software paths.
- RTL inspection for secret-dependent branches and indexes.
- Masking seam review: `KernelRepresentation::Masked` is reserved and rejected;
  a masked implementation is a research project, not a stub.
- Power/EM simulation may produce leakage hypotheses, but simulation is not a
  side-channel measurement.

Post-silicon **[LAB]**:

1. Define the device under test, clock, supply, and capture setup.
2. Collect fixed-vs-random traces for Keccak-f, NTT, and one full KEM/DSA
   operation.
3. Run a TVLA-style leakage assessment (e.g., ISO/IEC 17825 methodology) with
   a pre-registered number of traces and correction for multiple testing.
4. Run correlation power analysis and template attacks against intermediate
   values that the golden model can predict.
5. Evaluate EM leakage and fault injection (clock/voltage/EM glitch) against
   the secure counter and key vault.
6. Record negative results as carefully as positive ones.
7. Update the threat model and hazard log; never convert a lab result into a
   certification claim without an external process.

The `Masked` seam exists so a future design has an interface. Rejecting
`Masked` is not a countermeasure.

### 4.8 Evidence required at each stage

| Stage | Functional | Security | Build/provenance | Performance | Independent review |
| --- | --- | --- | --- | --- | --- |
| S0 | Golden vectors reviewed | Kernel side-channel class documented | Vector generation command + hashes | None | Kernel spec review |
| S1 | Bit-exact pass; Hw vs Soft differential | Control-flow CT review | RTL commit + simulator version | Cycle counts recorded | RTL + harness review |
| S2 | HIL tests pass | Key-vault/zeroize observation; fault injection of status bits | Bitstream hash + timing report | Measured on board | Board bring-up review |
| S3 | Netlist equivalence; ATPG coverage | DFT access review | PDK/EDA versions, synthesis script hash | Area/timing reports | Silicon sign-off review |
| S4 | Silicon bring-up; OTP monotonicity | PUF/OTP characterization; fault campaign | ATE log + silicon revision | Silicon measurements | Lab/silicon review |
| S5 | Countermeasure behavior | Leakage assessment + fault report | Capture config hash | Power/EM traces | External lab review |

## 5. Cross-repo governance

### 5.1 Versioning and ABI compatibility

Current state: all four repositories are 0.1.0 with ABI 1. They are separate
workspaces with separate lockfiles and no shared dependency.

Proposed policy:

- **Per-repo semver** for the crate/package; **integer ABI version** per C
  header, bumped on any layout, size, offset, status-value, or signature
  change.
- **Compatibility matrix** committed in this repository (or a future
  `pqstack` meta-repo): each row pins `pqcore`, `pqverify`, `pqforge_hal`,
  `pqfoundry`, and `pqfirmware` versions plus header ABI numbers.
- **Additive-only within an ABI major**: new functions may be added if the
  header diff and symbol list are updated deliberately; structs may not change
  size or offset.
- **N-1 compatibility test**: the new HAL/foundry/firmware must build and run
  against the previous ABI header for one release.
- Every header change regenerates the cbindgen output, updates C/C++ static
  asserts, and updates the owning repo's interface-control document.

### 5.2 Shared test vectors

Current state: pqverify has `testdata/acvp/` and `testdata/kat/`; pqcore has
`testdata/` corpora and `hw/golden/`; HAL has descriptor/ring tests; foundry has
wire/counter tests; there is no shared corpus.

Proposed:

- One canonical vector package per kernel and per protocol message, with a
  manifest recording origin, license, version, SHA-256 of every file, field
  format, and consuming harness (the pqcore planning convention).
- Consumers pin the manifest hash; no repository copies vectors silently.
- Categories: KAT/ACVP primitive vectors, ML-KEM/ML-DSA/SLH-DSA end-to-end
  vectors, HAL descriptor traces, pqverify checkpoint traces, foundry wire
  frames, counter power-loss matrices.
- Negative and tampered vectors live beside positive ones and are mandatory.
- A vector is retired only by a reviewed manifest change, never by deleting a
  file in place.

### 5.3 CI across repositories

Current: each repository has its own GitHub Actions workflow; pqcore has
`ci.yml` and `platforms.yml`, the others one `ci.yml` each. pqcore also has
local git hooks and `scripts/check-ci-local.sh` that mirrors every executable
CI job and fails closed on missing tools.

Proposed integration jobs:

| Job | Trigger | What it does |
| --- | --- | --- |
| `stack-matrix` | nightly + release train | Clones all repos at pinned SHAs and builds the compatibility matrix |
| `abi-diff` | PR touching a header | Compares generated headers and symbol lists across the matrix |
| `vector-sync` | PR touching vectors | Verifies manifest hashes and consumer pins |
| `evidence-schema` | PR touching verification evidence | Validates evidence manifest fields and claim classes |
| `cross-fuzz` | nightly | Runs the shared parsers (ACVP JSON, HAL frames, foundry wire) against the shared corpus |
| `reproducibility` | release | Two clean builds per artifact, compares hashes |

CI must not fetch floating branches; every cross-repo checkout is by commit SHA.
A failing integration job blocks the release train, not an individual repo's
main branch.

### 5.4 Release train

Proposed cadence: a named train (e.g., `pqstack-2027.01`) every quarter, with
an out-of-band security release path.

Order: pqcore (ABI and module) → pqverify (golden vectors and evidence) →
pqforge_hal (register map and transport) → pqfoundry (wire and provisioning) →
pqfirmware (device firmware) → host consumers.

Each train publishes: a manifest of commits and versions, header ABI numbers,
the vector manifest hash, the SBOM for each artifact, reproducible hashes, the
evidence index, and a changelog. Signed tags are a goal; pqcore records that
signed releases are not done today.

### 5.5 Security review

- Each repo has `SECURITY.md`; use its private disclosure path.
- One joint threat model per trust boundary, with pqfoundry's and HAL's
  existing threat models as inputs, not replacements.
- Every boundary change (header, wire format, key handle, counter) requires a
  security review recorded as an ADR.
- Maintain a shared hazard log that links each hazard to the owning repo's
  hazard log entry and the evidence that addresses it.
- Track CVEs per component; a CVE in one repo triggers a matrix-wide impact
  assessment.
- No security review substitutes for external audit; none is claimed.

### 5.6 SBOM and provenance

Current: only pqcore has a committed SPDX SBOM (`sbom/pqcore.spdx`) with a
freshness gate. pqverify, HAL, and foundry do not.

Proposed:

- Every repo emits SPDX 2.3 (or newer) on release, deterministic, with a fixed
  timestamp like pqcore's.
- Build provenance: record commit SHA, toolchain, command, environment lock,
  and output SHA-256 in a signed (when signing exists) or at least
  hash-addressed attestation file.
- No SLSA level is claimed; the goal is reproducibility and traceability, not a
  certification.
- Keep SBOMs for the Rust dependency graph and for firmware third-party code
  (C/C++ libraries, RTOS, vendor SDKs).

### 5.7 Documentation ownership

- This roadmap is owned by the pqcore docs/planning index owner.
- The layer and interface contracts (section 2) are jointly owned by the
  interface owners of pqcore, HAL, and foundry; changes require their review.
- Firmware documentation does not exist and will be owned by the future
  `pqfirmware` maintainers.
- `CODEOWNERS` resolves to `@turkananation` in pqverify, pqforge_hal, and
  pqfoundry; pqcore has no `CODEOWNERS` file. The single-owner model is a
  bus-factor risk recorded in the risk register.
- Every document states its claim boundary and last survey date. A document
  that cites another repo must pin the commit it read.

---

## 6. Phased roadmap M0–M8

Each milestone lists goal, work, exit criteria, dependencies, risks, and
hardware markers. Exit criteria are evidence-based; "done" means the artifact
exists and has been reviewed.

### M0 — Inventory and claim map

**Goal:** Establish the factual baseline across the five repositories.

**Work:** This document; per-repo inventory; trust boundary table; interface
inventory; identification that `pqfirmware` is absent; record of all ABI
versions and status-code collisions.

**Deliverables:** `docs/planning/INTEGRATION_ROADMAP.md`; index row for
`docs/planning/README.md` (section 9); review notes.

**Exit criteria:** The four existing repos' owners confirm the inventory is
accurate at pinned commits; the absent-firmware finding is accepted; the
non-claims are reviewed.

**Dependencies:** None.

**Risks:** Inventory drift as repos change; mitigated by pinning commit SHAs
in the document.

**Markers:** None.

### M1 — Interface contract freeze v1

**Goal:** Freeze the cross-boundary contracts before any adapter code.

**Work:**

1. Error-mapping specification (section 2.3) with a canonical class table and
   exhaustive per-ABI mapping tests.
2. Ownership and zeroization contract (2.5, 2.6).
3. Key-handle contract (2.7) and counter contract (2.8).
4. Entropy contract (2.9) and attestation envelope fields (2.10).
5. Decide whether a firmware command envelope reuses HAL frames (2.11).
6. Decide pqfirmware language and MISRA revision (3.2).

**Deliverables:** One or more ADRs in pqcore `docs/adr/` (or the owning repo),
plus a shared contract document, plus a conformance test crate that links all
four FFI libraries and checks the mapping tables.

**Exit criteria:** Every native error code maps to exactly one canonical
class; a table-driven test covers all codes; zeroization duties are written per
API; the key-handle and counter fields are specified; the language decision is
recorded.

**Dependencies:** M0.

**Risks:** The four ABIs may need additive changes; pqverify's `uintptr_t`
length and pqcore's `u32` lengths must be reconciled without truncation.

**Markers:** None.

### M2 — Evidence spine v1

**Goal:** Make pqverify the single evidence format for software and RTL.

**Work:**

- Define an evidence manifest schema: repository, commit, toolchain, command,
  artifact path, SHA-256, claim class, redaction, reviewer.
- Extend the checkpoint trace record to carry kernel ID, operation, input and
  expected words, observed words, stage, sequence, digest, accelerator status,
  and HAL frame sequence (section 1.4).
- Import pqcore `hw/golden/*.txt` as a read-only vector source; do not fork it.
- Add adapters so pqverify can consume HAL descriptor/completion traces from
  the simulated accelerator.
- Add negative tests: tampered digest, out-of-order sequence, oversize
  payload, truncated frame.

**Deliverables:** Schema document, manifest files for existing evidence,
adapter tests, and a pqverify report correlating a HAL simulation run with
pqcore golden vectors.

**Exit criteria:** One end-to-end simulated trace from HAL descriptor to
pqverify summary digest is reproducible by a single command; the manifest
validates; negative cases fail as expected.

**Dependencies:** M1; HAL simulated accelerator; pqcore golden vectors.

**Risks:** Coupling pqverify to HAL internals; keep the adapter at the
documented frame/descriptor level.

**Markers:** None.

### M3 — HAL-backed pqcore kernel backend

**Goal:** Implement `pqcore_hw_backend::KernelAccelerator` over `pqforge-hal`
in the simulated tier, with bit-identical differential tests.

**Work:**

- New adapter crate (location [DECISION]: pqcore `crates/platform/` or HAL
  `crates/`) implementing `KernelAccelerator::execute` by packing values into
  shared I/O, submitting a HAL descriptor, waiting for completion, and
  unpacking.
- Map `KernelOperation::{NttForward,NttInverse}` to HAL opcodes 1–4 for ML-KEM
  and ML-DSA.
- Map Keccak sponge operations to opcodes 16–18.
- Reject `KernelRepresentation::Masked` before touching hardware, preserving
  the existing seam.
- Translate HAL status to `pqcore_types::Error` by semantic class, never by
  number.
- Differential test against `SoftwareKernel` for every kernel and parameter
  set, plus fault injection (busy, faulted, offline, zeroize).

**Deliverables:** Adapter crate, tests, benchmark entry only after the tests
pass, and a design note recording the key-handle and zeroize behavior.

**Exit criteria:** All differential tests pass in the simulated tier; masked
requests are rejected with `Unsupported`; faults latch and recover per the HAL
policy; no allocation in the `no_std` path; size budget recorded.

**Dependencies:** M1, M2.

**Risks:** Descriptor overhead dominates small kernels; shared I/O alignment;
no key-handle semantics yet. No speedup is claimed.

**Markers:** None (simulation only). The FPGA variant is M6.

### M4 — pqfirmware charter and scaffold

**Goal:** Create the reserved firmware repository with an explicit, reviewed
scope and no cryptographic implementation.

**Work:**

- **[DECISION]** Create `pqfirmware` (repository topology, owner, license).
- Write the charter: language (3.2), MISRA revision, build system, targets,
  FIPS boundary labeling (3.3.1), and the rule that firmware never implements
  PQC algorithms.
- Scaffold: HAL register access through `pqforge-hal-regs`/`mmio` contracts,
  pqcore module host adapter (entropy, integrity, platform), foundry agent
  client, fixed-capacity key table, counter interface, command loop, and a
  deterministic host simulator.
- Add MISRA/static-analysis configuration and a reproducible host build.
- Add a test plan with T0 host tests only; no hardware claims.

**Deliverables:** New repository with charter, scaffold, HOST SIM tests,
analysis configuration, and a claim boundary.

**Exit criteria:** The scaffold builds reproducibly on the host, passes its
static analysis baseline, has no cryptographic code, and its documentation
states "not validated, not certified, no hardware tested".

**Dependencies:** M1 (contracts and language decision).

**Risks:** Creating a repository with no owner; language split from the Rust
stack; scope creep into crypto. All are recorded.

**Markers:** None for the scaffold; T2/T3 are M6/M7.

### M5 — RTL simulation and first co-simulation

**Goal:** Prove golden vectors against RTL and bind pqverify to real RTL.

**Work:**

- Select the first open RTL block (scaffold suggests Adams Bridge) and run
  pqcore golden Keccak-f and NTT vectors against it.
- Write owned Keccak-f and NTT RTL (route A), or record why the route changes.
- Build the Verilator harness that streams golden vectors and emits pqverify
  checkpoints at stage boundaries.
- Add cocotb tests for register behavior and fault injection.
- Record coverage and every mismatch.

**Deliverables:** RTL, testbench, checkpoint traces, coverage report, and a
pqverify summary digest for each kernel.

**Exit criteria:** Golden vectors pass bit-exactly on the selected RTL; owned
RTL passes the same vectors; `HwBackend` and `SoftBackend` are differentially
bit-identical; no mismatch is waived without a written deviation.

**Dependencies:** M2, M3; RTL availability.

**Risks:** Toolchain availability (Verilator, cocotb, simulator licenses);
vector format mismatch; schedule.

**Markers:** None (simulation), though a commercial simulator license may be
needed.

### M6 — FPGA prototype and provisioning dry run **[HW]**

**Goal:** Exercise the full stack on an FPGA with real board entropy and a
provisioning ceremony.

**Work:**

- FPGA bring-up of the Caravel-compatible register map, key vault, and zeroize.
- Board entropy source with health tests; replace the placeholder LFSR in any
  test that claims entropy behavior.
- pqfoundry ceremony against the FPGA device agent: PUF enrollment (board
  double if no PUF), index reserve/commit, CSR request, audit verification.
- pqfirmware command loop on the FPGA; HAL transport over the board link.
- pqverify checkpoint traces over the transport.
- Record timing closure, resource use, bitstream hash, and every measured
  number.

**Exit criteria:** End-to-end provision → operate → zeroize flow works on the
board; power-loss matrix passes for the counter; measured records exist for
every claimed number; all claims are updated to "FPGA-measured" only where
measured.

**Dependencies:** M5; FPGA board and toolchain; pqfirmware scaffold.

**Risks:** Board availability, timing closure, clock/reset bring-up, entropy
quality, PUF absence. Without a board this milestone is blocked, not faked.

**Markers:** **[HW]**

### M7 — ASIC flow and silicon bring-up **[SILICON]**

**Goal:** Take the proven RTL through synthesis to silicon and characterize the
physical roots of trust.

**Work:** Synthesis, DFT, equivalence, ATPG, ATE vectors, fabrication,
package bring-up, PUF/OTP characterization, index monotonicity under real
power loss, HAL and foundry runs against silicon, and a silicon errata process.

**Exit criteria:** Silicon boots; register tests pass; OTP index never reuses
a value across a power-loss campaign; PUF stability is characterized and
recorded; ATE log and silicon revision are archived; every performance number
is measured on silicon.

**Dependencies:** M6; PDK, EDA, foundry, ATE.

**Risks:** Cost, schedule, yield, errata, PUF instability. All require the
hardware/lab marker.

**Markers:** **[SILICON]**

### M8 — Side-channel/fault evaluation and validation readiness **[LAB]**

**Goal:** Produce honest lab evidence and a validation-readiness package that
contains no validation claim.

**Work:**

- TVLA-style leakage assessment, CPA/template attacks, EM, fault injection on
  the counter and key vault.
- Update the threat model, hazard log, and countermeasure plan.
- Assemble the FIPS 140-3 submission-readiness index: module boundary,
  finite-state model, services, SSP, self-tests, integrity, entropy, zeroization,
  ABI, SFR drafts, and the list of missing evidence.
- Record every open gap; do not fill one with a claim.

**Exit criteria:** Lab report reviewed with positive and negative results;
countermeasures tracked; readiness index lists every required artifact and its
status; the phrase "designed to be submitted, not validated" appears in every
release artifact.

**Dependencies:** M7; lab access; external validation engagement **[EXTERNAL]**.

**Risks:** Lab cost/time, discovered weaknesses requiring redesign, and the
temptation to overclaim. The last is a documentation-review risk.

**Markers:** **[LAB]**, **[EXTERNAL]** for validation.

### 6.9 Milestone summary

| Milestone | Theme | Hardware needed | Primary repos | Exit evidence |
| --- | --- | --- | --- | --- |
| M0 | Inventory and claim map | no | all | This document reviewed |
| M1 | Contract freeze | no | pqcore, HAL, foundry, pqverify | ADRs + conformance tests |
| M2 | Evidence spine | no | pqverify, pqcore, HAL | Reproducible trace + manifest |
| M3 | HAL-backed kernel backend | no (sim) | pqcore, HAL | Differential tests pass |
| M4 | pqfirmware charter | no | pqfirmware (new) | Reproducible host build + analysis |
| M5 | RTL co-simulation | simulator | pqcore, pqverify | Golden vectors pass on RTL |
| M6 | FPGA + provisioning | **[HW]** | all | HIL log + bitstream + ceremony |
| M7 | ASIC + silicon | **[SILICON]** | all | Silicon bring-up report |
| M8 | Lab + validation readiness | **[LAB]** | all | Lab report + readiness index |

### 6.10 Risk register

| ID | Risk | Impact | Likelihood | Mitigation | Owner |
| --- | --- | --- | --- | --- | --- |
| R1 | Status-code collision causes wrong error handling | high | high | Semantic mapping table + exhaustive tests; never map by number | M1 |
| R2 | ABI drift between the four headers | high | medium | Compatibility matrix + N-1 tests + header diff job | Governance |
| R3 | `pqfirmware` never gets an owner | high | medium | M4 decision; if declined, record the roadmap as software-only | Project owner |
| R4 | No hardware/lab access | high | high (currently) | Mark M6–M8 blocked; do not substitute simulation claims | Project owner |
| R5 | Entropy source absent from HAL map | medium | high | Firmware brings its own TRNG; or a reviewed register-map ABI change | HAL owner |
| R6 | Key-vault zeroize cannot be confirmed | high | high | Treat as request-only; add a status mechanism in a future ABI | HAL + foundry |
| R7 | Stateful signature index reuse | critical | low if hardware | OTP/monotonic counter, reserve-burn-commit, power-loss matrix | Foundry + firmware |
| R8 | FIPS boundary mislabeling in firmware docs | high | medium | Rule set in 3.3.1; documentation review gate | All |
| R9 | pqverify mistaken for RTL proof | high | medium | Spine rule; checkpoint claims limited to observations | pqverify owner |
| R10 | Only pqcore has SBOM/reproducibility | medium | high | Extend to all repos (5.6) | Governance |
| R11 | pqcore hash size budget already exceeded | medium | high | Track flash budget in firmware; do not hide it | pqcore owner |
| R12 | Single-maintainer bus factor | high | high | CODEOWNERS expansion; review rotation | Project owner |
| R13 | No signed releases | medium | high | Signing plan in release train | Governance |
| R14 | PUF/OTP doubles mistaken for silicon | high | medium | Repeated non-claims; M7 characterization required | Foundry owner |
| R15 | Side-channel evidence overclaimed | critical | medium | Lab-only claims; negative results recorded | M8 |

---

## 7. Non-claims

This roadmap does **not** claim:

- FIPS 140-3 validation, CMVP listing, CAVP/ACVP certification, or that any
  module is validated. pqcore is designed to be submitted; no certificate
  exists; every registry row is `draft`; every service indicator is
  `NonApproved`.
- NASA/JPL certification or flight qualification. Practices are aligned with,
  not certified to, the cited standards.
- That pqfirmware exists, is MISRA compliant, or has been assessed.
- That pqverify proves RTL equivalence, timing equivalence, or cryptographic
  security.
- Side-channel resistance, fault resistance, or masking. `Masked` is reserved
  and rejected; ctgrind/Callgrind are dynamic evidence, not proof.
- Any speedup, throughput, area, power, or latency improvement. No performance
  number is asserted.
- That pqfoundry's PUF/OTP or the HAL accelerator is silicon behavior. They
  are software doubles/simulations today.
- That any attestation format is implemented or secure.
- That the proposed contracts in section 2 are implemented. They are not.

## 8. Open decisions

| ID | Decision | Options | Blocking |
| --- | --- | --- | --- |
| D1 | pqfirmware language | C++17 + MISRA C++:2023 vs Rust | M4 |
| D2 | pqfirmware repository topology | New repo vs pqcore subdirectory vs monorepo | M4 |
| D3 | Key-handle encoding | Slot+generation+class vs opaque table index | M1 |
| D4 | Counter binding | OTP only vs OTP + hardware monotonic mirror | M1/M6 |
| D5 | Entropy path | SoC TRNG outside the accelerator vs new HAL register window | M1 |
| D6 | Firmware command envelope | Reuse HAL frames vs a new framed protocol | M1 |
| D7 | Attestation envelope | Define now vs defer until a verifier exists | M1/M6 |
| D8 | Shared vector package location | pqcore vs a new `pqstack-vectors` repo | M2 |
| D9 | Adapter crate location | pqcore platform vs HAL crates | M3 |
| D10 | Release train cadence | Quarterly vs event-driven | Governance |
| D11 | Opcode allocation policy | HAL owns all vs class-based ranges | M1 |
| D12 | Hardware module boundary | One module including the accelerator vs separate hardware module | M7/M8 |

## 9. Index row for `docs/planning/README.md` (report only)

The owner of `docs/planning/README.md` should add this row to the
cross-cutting plan table:

```markdown
| [INTEGRATION_ROADMAP.md](INTEGRATION_ROADMAP.md) | Cross-repo integration of pqcore, pqverify, pqforge_hal, pqfoundry, and the reserved pqfirmware design space: layer model, trust boundaries, ABI/data contracts, SIM/FPGA/ASIC paths, governance, and M0–M8 milestones | planning only; pqfirmware does not exist, no hardware integration is implemented, and no validation, performance, or side-channel claim is made |
```

No other file was changed by this document.
