# PQCORE SCAFFOLD

Status: Draft v0.1, 2026-12-18
Owner: TBD (add your name)
Project: pqcore (working name, check crates.io and GitHub for collisions before committing)

A pure Rust post-quantum cryptography library, designed from the first commit so that it can be submitted for FIPS 140-3 validation, can grow as new algorithms are standardized and certified, runs anywhere Rust runs, and can be translated into hardware.

This document follows the standards and layout conventions of the lokichar project (SCAFFOLD.md, DEPENDENCY_POLICY.md, ADRs, requirement IDs, evidence-first rules). It is the reference for how the repository is laid out, why, and which rules keep the design honest.

## 1. Goals and non-goals

### Goals

| ID | Goal |
|---|---|
| G1 | Pure Rust, written from scratch: ML-KEM (FIPS 203), ML-DSA (FIPS 204), SLH-DSA (FIPS 205), LMS/HSS and XMSS/XMSS^MT (SP 800-208), plus the hash, DRBG, and math layers they need. |
| G2 | Designed for FIPS 140-3 validation from the start. The module boundary, lifecycle, self-tests, approved-service indicator, zeroization, and documentation set are structural, not retrofitted. |
| G3 | New algorithms (FN-DSA, HQC, later standards) are added as plugins. Certification status is data, not code. |
| G4 | Deployable anywhere Rust runs: `std`, `no_std`, no heap, WebAssembly, bare-metal Arm and RISC-V. |
| G5 | Hardware translatable: algorithms decompose into fixed-width kernels with a bit-exact golden model, so RTL can be verified against the software by co-simulation. |
| G6 | Evidence first: known-answer tests, ACVP vectors, proofs, fuzzing, differential testing, and constant-time checks gate every claim. |

### Non-goals

- Claiming validation, compliance, or certification before a certificate exists for that exact module version and environment (section 15).
- Protecting against physical side-channel attacks in software. Hardware countermeasures are a hardware-track concern (section 9).
- Being a protocol library (no TLS, X.509, or CMS in the core). Those are consumers.
- Shipping a zoo of non-NIST algorithms in v1.
- Replacing an HSM. Stateful hash-based signing belongs in hardware (section 8).

## 2. What "can be FIPS validated" actually means

FIPS 140-3 validation applies to a cryptographic **module**, at a specific version, in specific **operational environments**, run in an **approved mode**. It is not a property of a language or a library. The path is: algorithm validation through NIST's CAVP/ACVP, module testing by an accredited laboratory, then CMVP review and a certificate. Queue times are outside your control, so check current CMVP statistics before planning.

Validation is also not a design-time switch. What can be locked in from day one is a set of structural decisions that make a later submission possible and keep the validated surface small and stable:

| Decision | Consequence in the design |
|---|---|
| F1 Defined cryptographic boundary | One crate, `pqcore-module`, is the boundary. Only it exposes approved services. Internal crates are not public API for module users. |
| F2 Approved versus non-approved separation | Non-approved algorithms and parameter sets live outside the boundary (separate crates) and are unreachable from approved services. Every service call returns a service indicator. |
| F3 Lifecycle state machine | `Uninitialized`, `SelfTesting`, `Operational`, `Error`. Cryptographic services exist only in `Operational`. Modeled with typestate plus a runtime check. |
| F4 Self-tests | Software integrity test before any service, cryptographic algorithm self-tests (CASTs) per current CMVP guidance, and pairwise consistency tests after key generation where required. Any failure puts the module in `Error` and zeroizes. |
| F5 Entropy and DRBG | An SP 800-90A DRBG lives inside the boundary. Entropy comes from a platform adapter through a trait. Each platform's entropy source needs its own assessment, so "approved mode available" is a per-platform property. |
| F6 Zeroization | Every secret type is zeroized on drop, on error, and by an explicit service. |
| F7 Security parameter management | Keys are typed objects. Critical and public security parameters are listed in a table that CI checks against the code. |
| F8 Frozen validated branches | After a submission, boundary changes follow a controlled path. Keep the boundary small and stable. |
| F9 Documentation set | Security Policy, finite state model, service table, SSP table, self-test table, and operational environment list live in `docs/fips/` and are checked against the registry and code. |
| F10 Everything in the boundary is owned code | No third-party crates inside the boundary in v1. Every dependency inside the boundary would itself need laboratory review. |

Risks stated plainly:

- I am not aware of a validated pure Rust cryptographic module. The software integrity test for a Rust binary (linker-section markers, static linking, toolchain in the build records) needs early agreement with a laboratory. Treat this as the top technical risk (R1).
- Laboratory fees, sponsorship, and queue time can dominate the schedule. The design makes validation possible. It does not make it fast or free.
- Validated environments are specific. WebAssembly and bare-metal targets are separate operational environments and each needs its own testing or a permitted affirmation.

## 3. Placement tests

Apply in order. The first clear answer wins.

1. **Dependency direction.** Lower layers never know about higher ones.
2. **Boundary membership.** Is this code inside the cryptographic boundary? Inside means frozen, minimal, owned, and validated. Outside means free to change.
3. **Verification tier.** Code we want to prove or fuzz goes in small crates with no I/O.
4. **Rate of change.** Algorithm math changes rarely after approval. Registry data, platform adapters, and tooling change often.
5. **Secret handling.** Does it touch secret material? Then constant-time rules and secret-type rules apply.
6. **Hardware translatability.** Is it a kernel? Then the HW-Rust subset rules apply (section 9).
7. **Approval status.** Draft or non-approved algorithms never enter an approved path.

## 4. Repository tree

```
pqcore/
├─ Cargo.toml  rust-toolchain.toml  deny.toml  clippy.toml  rustfmt.toml
├─ registry/
│  └─ algorithms.toml            single source of truth for algorithms and approval status
├─ crates/
│  ├─ core/                      no_std, no alloc, forbid(unsafe_code)
│  │  ├─ pqcore-types/           ids, sizes, error enums, ServiceIndicator
│  │  ├─ pqcore-ct/              constant-time helpers (select, eq, cmov, masks)
│  │  ├─ pqcore-hash/            SHA-2, SHA-3, SHAKE, HMAC (owned code)
│  │  ├─ pqcore-math/            modular arithmetic, NTT, polynomials, kernel traits
│  │  ├─ pqcore-drbg/            SP 800-90A DRBG, EntropySource trait
│  │  └─ pqcore-registry/        generated const tables from registry/algorithms.toml
│  ├─ secret/
│  │  └─ pqcore-secret/          zeroize and secret containers (only unsafe in the core tier)
│  ├─ algos/                     one crate per algorithm family, forbid(unsafe_code)
│  │  ├─ pqcore-mlkem/
│  │  ├─ pqcore-mldsa/
│  │  ├─ pqcore-slhdsa/
│  │  ├─ pqcore-lms/
│  │  ├─ pqcore-xmss/
│  │  └─ experimental/           outside the boundary: pqcore-fndsa, pqcore-hqc
│  ├─ module/
│  │  └─ pqcore-module/          THE cryptographic boundary: lifecycle, self-tests, services
│  ├─ platform/                  adapters, each a distinct operational environment
│  │  ├─ pqcore-platform-std/
│  │  ├─ pqcore-platform-wasm/
│  │  ├─ pqcore-platform-baremetal/
│  │  └─ pqcore-hw-backend/      driver that offloads kernels to an accelerator
│  ├─ ffi/
│  │  └─ pqcore-ffi/             C ABI (unsafe quarantined here)
│  └─ tools/                     std, host only
│     ├─ pqcore-ref/             executable specification, independent of optimized code
│     └─ pqcore-vectors/         ACVP and KAT loaders, Wycheproof, differential harness
├─ hw/
│  ├─ golden/                    bit-exact kernel vectors generated from the Rust model
│  ├─ rtl/                       RTL for kernels (hand-written or generated, see section 9)
│  └─ cosim/                     co-simulation harness running golden vectors against RTL
├─ verification/
│  ├─ fuzz/                      cargo-fuzz targets (own workspace, nightly)
│  ├─ props/                     property and differential tests
│  ├─ ct/                        timing and memory-tag checks
│  └─ evidence/                  ACVP results, KAT logs, certificate references
├─ xtask/                        verify, registry-check, fips-docs, kat, acvp, hw-lint, trace
└─ docs/
   ├─ REQUIREMENTS.md  THREAT_MODEL.md  RESULTS.md  DEPENDENCY_POLICY.md  DEPENDENCIES.md
   ├─ fips/                      Security Policy draft, finite state model, SSP, services, self-tests
   ├─ hw/                        KERNEL_SPEC.md, interface and latency specs
   ├─ adr/                       decision records
   └─ trades/                    trade studies
```

## 5. Dependency rules

### Allowed edges

| Crate | May depend on |
|---|---|
| pqcore-types | none |
| pqcore-ct | types |
| pqcore-secret | types |
| pqcore-hash | types, ct |
| pqcore-math | types, ct |
| pqcore-drbg | types, ct, secret, hash |
| pqcore-registry | types |
| pqcore-mlkem, pqcore-mldsa | types, ct, secret, hash, math |
| pqcore-slhdsa, pqcore-lms, pqcore-xmss | types, ct, secret, hash |
| pqcore-module | types, ct, secret, hash, drbg, registry, mlkem, mldsa, slhdsa, lms, xmss |
| experimental algorithm crates | types, ct, secret, hash, math |
| pqcore-platform-* | types, secret, drbg, module |
| pqcore-hw-backend | types, math |
| pqcore-ffi | types, module |
| pqcore-ref | types (and `std`), deliberately nothing else |
| pqcore-vectors | everything (host only) |

### Forbidden edges

- The boundary (`pqcore-module` and everything it depends on) never depends on `std`, `alloc`, platform crates, `ffi`, `tools`, or any experimental crate.
- Experimental crates are never reachable from `pqcore-module`.
- `pqcore-ref` never depends on an optimized implementation, so it stays a useful oracle.
- No third-party crate in the boundary in v1 (F10). `cargo xtask deps` enforces the table and this rule.

## 6. Crate responsibilities

**pqcore-types.** Algorithm ids, parameter-set markers, size constants, typed error enums, `ServiceIndicator` (`Approved`, `NonApproved`). No logic.

**pqcore-ct.** Constant-time select, compare, conditional move, masks, and checked arithmetic helpers. The only place that deals with compiler-barrier tricks, so there is one audited spot.

**pqcore-secret.** Zeroization with volatile writes and fixed-size secret containers. This is the only core-tier crate allowed `unsafe`, kept to a few lines and inventoried. Alternative (decision D-P3): depend on a vetted zeroize crate, which then sits inside the boundary and needs review.

**pqcore-hash.** SHA-256, SHA-512, SHA3-256/512, SHAKE128/256, HMAC. Owned code, because it is inside the boundary and must pass its own algorithm validation.

**pqcore-math.** Modular reduction (Barrett, Montgomery) with proven bounds, NTT and inverse NTT generic over ring parameters, polynomial operations. Also defines the **kernel traits** that hardware backends implement (section 9). Shared by ML-KEM and ML-DSA.

**pqcore-drbg.** An SP 800-90A DRBG (HMAC_DRBG first, since it reuses `pqcore-hash` and avoids needing AES in v1) and the `EntropySource` trait that platform adapters implement.

**pqcore-registry.** Const tables generated from `registry/algorithms.toml`. Used for dispatch, approved-mode gating, documentation generation, ACVP planning, and the hardware kernel map.

**Algorithm crates.** One per family. Each implements the kind traits (section 7) for its parameter sets, forbids unsafe, and contains its own Kani harnesses. No algorithm crate depends on another algorithm crate.

**pqcore-module.** The boundary. Owns the lifecycle state machine, runs self-tests, holds the DRBG, enforces approved-mode rules, returns the service indicator, and exposes the stable public API. Depends on every approved algorithm crate. Defines the platform traits (`IntegrityRegion`, `StateStore`).

**Platform crates.** Provide entropy, the integrity-test region, and (for stateful signing) non-volatile storage. Each is a documented operational environment. Unsafe is allowed here and inventoried.

**pqcore-ffi.** C ABI for other languages. Unsafe quarantined.

**pqcore-ref.** A readable transcription of the FIPS pseudocode using plain integer arithmetic. Not constant-time, not fast. It is the executable specification and the first oracle for every optimized implementation.

**pqcore-vectors.** Loads ACVP, KAT, and Wycheproof vectors, runs differential tests against `pqcore-ref`, against independent implementations, and against a validated provider such as the AWS-LC module (see lokichar ADR-0004).

## 7. Algorithm registry and extensibility

### Registry as the single source of truth

```toml
# registry/algorithms.toml (sketch)
[[algorithm]]
id = "ML-KEM-768"
kind = "kem"
standard = "FIPS 203"
security_category = 3
approval = "approved"        # approved | approved-conditional | draft | non-approved
evidence = ["verification/evidence/acvp/ml-kem-768.json"]
cavp_cert = ""               # filled in when a certificate exists
```

Rules:

- `approval = "approved"` requires evidence files that exist. `cargo xtask registry-check` fails otherwise (PQC-REG-002).
- The registry generates the dispatch tables, the approved-algorithm table in the Security Policy, the ACVP test plan, and the hardware kernel map (PQC-REG-004).
- A status change, for example a draft becoming final, is a reviewed data change and a DECISIONS entry. It never silently changes behavior.
- LMS and XMSS entries list only the parameter sets that SP 800-208 approves, which NIST describes as SHA-256 or SHAKE256 with 192-bit or 256-bit outputs.

### Kind traits

Algorithms implement small traits by kind: `Kem`, `Signature`, `StatefulSignature`, `Xof`, `Hash`, `Mac`, `Drbg`. Parameter sets are marker types (`MlKem768`, `MlDsa65`, and so on).

```rust
// Sketch only. Associated types hold concrete arrays because stable Rust
// does not allow const expressions in generic array lengths.
pub trait Kem {
    type Params: ParameterSet;
    type EncapsulationKey: AsRef<[u8]>;
    type DecapsulationKey; // a secret container, zeroized on drop
    type Ciphertext: AsRef<[u8]>;
    type SharedSecret;     // a secret container

    fn keygen(rbg: &mut impl Rbg) -> Result<(Self::EncapsulationKey, Self::DecapsulationKey), Error>;
    fn encaps(ek: &Self::EncapsulationKey, rbg: &mut impl Rbg) -> Result<(Self::Ciphertext, Self::SharedSecret), Error>;
    fn decaps(dk: &Self::DecapsulationKey, ct: &Self::Ciphertext) -> Result<Self::SharedSecret, Error>;
}
```

Two API forms, both zero-allocation:

- **Typed**: generics over parameter-set markers, resolved at compile time.
- **Id-based**: dispatch by `AlgId` through a `match` generated from the registry, for FFI, ACVP, and configuration-driven use.

### Adding a new algorithm

1. Add a crate under `algos/` (or `algos/experimental/` while it is a draft). Implement the kind trait.
2. Add rows to `registry/algorithms.toml` with `approval = "draft"` or `"non-approved"`.
3. Write the executable specification in `pqcore-ref` and the KATs.
4. Add Kani harnesses, fuzz targets, and constant-time notes.
5. Map its kernels in `docs/hw/KERNEL_SPEC.md`.
6. When the standard is final and evidence exists, flip the registry row and register the service in `pqcore-module`.

Steps 1 to 5 never edit existing algorithm crates. Step 6 is the only boundary change (PQC-REG-003).

### Algorithms in scope and status

| Algorithm | Standard | Status to track |
|---|---|---|
| ML-KEM-512/768/1024 | FIPS 203 | Final |
| ML-DSA-44/65/87 | FIPS 204 | Final |
| SLH-DSA, 12 parameter sets (SHA2 and SHAKE, 128/192/256, small and fast) | FIPS 205 | Final |
| LMS/HSS, XMSS/XMSS^MT | SP 800-208, RFC 8554, RFC 8391 | Approved, with hardware restriction (section 8) |
| FN-DSA | FIPS 206 | Draft. One secondary source reports that as of 10 December 2026 the initial public draft has not been published. Treat as experimental. |
| HQC | planned FIPS 207 | Planned. Backup KEM selected March 2025, final standard expected later. Treat as experimental. |
| Hybrid and combiner constructions | SP 800-227 and protocol specifications | Track, decide per use |

Re-check the status column on the day you rely on it. Statuses move.

## 8. Stateful hash-based signatures (LMS, XMSS)

NIST SP 800-208 approves these schemes but requires that key generation and signature generation happen in hardware cryptographic modules that do not allow secret keying material to be exported. NIST has said it is working on a revision that would allow key export while mitigating the security concerns. Design consequences:

- **Verification** is public-data work and is a normal approved software service (PQC-STH-002).
- **Key generation and signing** are not approved software services. A software implementation exists for testing, for the hardware reference model, and as a non-approved development feature, and the service indicator reports `NonApproved`.
- The `StatefulSigner` API forces persist-then-sign: the state is durably advanced through a `StateStore` before any signature is released (PQC-STH-001). Exhaustion is reported before it happens and the counter never wraps (PQC-STH-003).
- The natural home for signing is the hardware track (section 9). Operational guidance for state and backup management is covered by RFC 10033 (informational, September 2026).
- Track the SP 800-208 revision. If key export is permitted later, update the registry and the ADR, not the architecture.

## 9. Hardware translation

"Translated into hardware code" is the most research-grade goal in this document, so it is stated as an achievable ladder with explicit exit criteria, not as a promise of automatic conversion.

### Architecture: make kernels the unit of translation

Every algorithm decomposes into a small set of fixed-size kernels plus control logic.

| Layer | Content | Hardware meaning |
|---|---|---|
| L0 Specification model | `pqcore-ref`: readable transcription of the standards | The oracle for everything below |
| L1 Kernels | NTT and inverse NTT, pointwise multiply, compress and decompress, bit pack and unpack, Keccak-f[1600], SHA-2 compression, WOTS chain step, rejection samplers, hint operations | The datapath. Each is a candidate hardware block. |
| L2 Algorithms | Sequencing of kernels | A sequencer or microcode table in hardware, ordinary Rust in software |
| L3 Backends | `SoftBackend`, optional SIMD backends, `HwBackend` driving an accelerator over MMIO or a bus | Same kernel traits, bit-identical results |

Keep control and datapath separate. Kernel behavior is specified in `docs/hw/KERNEL_SPEC.md`: inputs, outputs, bit widths, value bounds, latency class, and side-channel class. All kernel interfaces use canonical byte encodings so software and hardware interchange data directly.

### HW-Rust subset rules for kernels (PQC-HW-002)

- No heap, no recursion, no dynamic dispatch, no floating point, no panics.
- Fixed-width integer types in interfaces. No `usize` in kernel signatures.
- Loop bounds are compile-time constants, or have an explicit documented maximum.
- Memory is fixed-size arrays with documented access patterns.
- Secret-dependent control flow is forbidden (it is also a constant-time rule).
- No `unsafe`, no `std`.

`cargo xtask hw-lint` checks these mechanically where possible and flags the rest for review.

### Route options for producing RTL (decide by spike, ADR-H1)

| Route | What it is | Assessment |
|---|---|---|
| A. Hand-written RTL, verified against the Rust golden model | The industry-normal route. Adams Bridge is an example: an open-source ML-DSA and ML-KEM accelerator integrated into the Caliptra root of trust, with masking and shuffling countermeasures, published under Apache 2.0. | Most reliable. Highest effort. Compatible with everything in this design. |
| B. Rust-subset to Verilog transpilation | RustHDL and its successor RHDL compile a subset of Rust to synthesizable Verilog. | Plausible for kernels. Maturity must be evaluated on a real kernel, and the subset is not the same as HW-Rust above. |
| C. High-level synthesis from LLVM IR | Experimental crates such as `rust_hls` feed Rust-generated LLVM IR to the Bambu HLS tool. | Experimental by its own description. Try on one kernel, expect restrictions. |
| D. Equivalence checking | Prove RTL equals the Rust model for a kernel using formal tools. | Evaluate later. Valuable for a certification story, tool choice open. |

### Ladder with exit criteria

1. **Specification ready.** `docs/hw/KERNEL_SPEC.md` complete for Keccak-f and NTT, with bit-exact golden vectors in `hw/golden/` (PQC-HW-001, 003).
2. **Co-simulation proven.** Run the golden vectors against an existing open RTL block (for example Adams Bridge for ML-KEM-1024 or ML-DSA-87) to prove the vectors and kernel boundaries are correct before writing any RTL (PQC-HW-005).
3. **Own RTL for one kernel set.** Keccak-f and NTT, through route A first, then compare route B on the same kernel (PQC-HW-006).
4. **Backend swap.** `HwBackend` and `SoftBackend` are differentially tested to be bit-identical (PQC-HW-004).
5. **Full accelerator.** ML-KEM or ML-DSA end to end in hardware. Stretch (PQC-HW-007).

### Hardware caveats

- A hardware module is validated separately from the software module and includes physical-security requirements.
- Hardware needs side-channel countermeasures (masking, shuffling, constant-time control). Reserve a seam in the kernel interfaces for masked or shared representations (PQC-HW-008) even if v1 has none.
- Stateful signing in hardware is where SP 800-208 expects it.

## 10. Constant-time and secret-handling rules

- No secret-dependent branches, array indices, early returns, or variable-time operations (including division and remainder on secrets).
- Secret types do not implement `Eq`, `Ord`, `Index`, or a `Debug` that shows contents. Comparison goes through `pqcore-ct`.
- Intentionally variable-time operations are listed with justification, for example rejection-sampling loops whose timing depends only on data that is public or independent of the secret. Document each one (PQC-CT-005).
- Software constant-time is best effort across compilers and targets. State this in the Threat Model. Evidence comes from several angles: coding rules and types, dynamic timing tests on `std` targets (informational), a memory-tag check in the style of ctgrind, and disassembly review for the hot paths.
- Zeroization covers drop, error, and explicit service paths (PQC-FIPS-010).

## 11. Portability

- `no_std` and no heap by default in every core, algorithm, and module crate. An `alloc` feature may exist for convenience in tools, never in the boundary.
- Caller-provided workspace buffers sized by documented constants. No hidden large stack arrays. Worst-case stack per operation is documented and measured (PQC-PORT-004). Lattice and hash-based schemes can need large working memory, so offer `low-memory` variants such as on-the-fly expansion where it helps embedded targets.
- Explicit endianness in every encoding, tested on a big-endian target under emulation.
- Targets in CI: x86_64, aarch64, `wasm32-unknown-unknown`, `thumbv7em-none-eabihf`, a bare-metal RISC-V target, and one big-endian target under QEMU.
- Optional optimized backends (SIMD) are separate crates. They must produce bit-identical output and are differentially tested against the portable backend. Correctness first, speed second.
- Reproducible builds: pinned toolchain, `--locked`, build twice and compare.

## 12. Requirements

Verification: T test, P Kani proof, F fuzz, A static or build analysis, I inspection, D demonstration, S scenario or co-simulation. Priority: M must, S should, X stretch.

### FIPS

| ID | Requirement | Pri | Verif |
|---|---|---|---|
| PQC-FIPS-001 | All approved-mode services are reachable only through `pqcore-module`. | M | A, I |
| PQC-FIPS-002 | The module implements Uninitialized, SelfTesting, Operational, and Error, and offers cryptographic services only in Operational. | M | T, I |
| PQC-FIPS-003 | A software integrity test runs before any service. | M | T |
| PQC-FIPS-004 | Cryptographic algorithm self-tests run for each approved algorithm per current CMVP guidance. | M | T |
| PQC-FIPS-005 | Pairwise consistency tests run after key pair generation where required. | M | T |
| PQC-FIPS-006 | Every service returns an approved-service indicator. | M | T |
| PQC-FIPS-007 | Non-approved algorithms and parameter sets are unreachable from approved services and live outside the boundary. | M | A |
| PQC-FIPS-008 | Any self-test failure moves the module to Error, zeroizes secrets, and produces no cryptographic output. | M | T, S |
| PQC-FIPS-009 | An SP 800-90A DRBG sits inside the boundary, and approved key generation is refused without a valid entropy source declaration. | M | T |
| PQC-FIPS-010 | All secrets are zeroized on drop, on error, and by an explicit service. | M | T, I |
| PQC-FIPS-011 | An on-demand self-test service exists. | S | T |
| PQC-FIPS-012 | `docs/fips/` (Security Policy draft, finite state model, SSP, service, and self-test tables) is checked against registry and code by CI. | M | A |
| PQC-FIPS-013 | Validated release branches are frozen, and boundary changes after submission need an ADR and an impact note. | S | I |
| PQC-FIPS-014 | The module exposes one stable public API and re-exports no internal crate. | M | A |

### Algorithms and registry

| ID | Requirement | Pri | Verif |
|---|---|---|---|
| PQC-ALG-001 | ML-KEM-512/768/1024 per FIPS 203, including input checks and implicit rejection. | M | T, P, F |
| PQC-ALG-002 | ML-DSA-44/65/87 per FIPS 204, with context strings, deterministic and hedged signing, and the pre-hash variant. | M | T, P, F |
| PQC-ALG-003 | All twelve SLH-DSA parameter sets per FIPS 205. | M | T, F |
| PQC-ALG-004 | LMS/HSS and XMSS/XMSS^MT verification for SP 800-208 approved parameter sets. | M | T, F |
| PQC-ALG-005 | LMS and XMSS key generation and signing exist only as a non-approved development feature and in the hardware track. | S | A |
| PQC-ALG-006 | SHA-2, SHA-3, SHAKE, and HMAC are implemented inside the boundary. | M | T |
| PQC-ALG-007 | Each algorithm passes the applicable ACVP vectors and published KATs. | M | T |
| PQC-ALG-008 | Each algorithm offers a typed API and a registry-generated id-based dispatch API. | M | I |
| PQC-ALG-009 | FN-DSA and HQC exist only behind an `experimental` feature, outside the boundary, reported NonApproved. | X | A |
| PQC-REG-001 | `registry/algorithms.toml` is the single source of algorithm id, standard, parameter set, category, approval, and evidence. | M | I |
| PQC-REG-002 | An approved status requires existing evidence files, enforced by `cargo xtask registry-check`. | M | A |
| PQC-REG-003 | Adding an algorithm requires no edit to existing algorithm crates. | M | I |
| PQC-REG-004 | The registry generates dispatch tables, the Security Policy algorithm table, the ACVP plan, and the hardware kernel map. | M | A |

### Stateful signatures

| ID | Requirement | Pri | Verif |
|---|---|---|---|
| PQC-STH-001 | The signer API persists advanced state through a `StateStore` before releasing any signature. | M | T, S |
| PQC-STH-002 | Approved software services for LMS and XMSS are verification only. | M | A |
| PQC-STH-003 | State exhaustion is reported before it occurs, and counters never wrap. | S | T |

### Constant time and secrets

| ID | Requirement | Pri | Verif |
|---|---|---|---|
| PQC-CT-001 | No secret-dependent branches, indices, or variable-time operations in algorithm crates. | M | I, T |
| PQC-CT-002 | Secret types do not implement `Eq`, `Ord`, `Index`, or content-revealing `Debug`. | M | A |
| PQC-CT-003 | Dynamic timing tests run on `std` targets in CI (informational). | S | T |
| PQC-CT-004 | A ctgrind-style memory-tag check runs on the hot paths. | S | T |
| PQC-CT-005 | Intentional variable-time operations are listed with justification. | M | I |

### Portability, resources, build

| ID | Requirement | Pri | Verif |
|---|---|---|---|
| PQC-PORT-001 | Core, algorithm, and module crates are `no_std` with no heap by default. | M | A |
| PQC-PORT-002 | CI builds for x86_64, aarch64, wasm32, Cortex-M, a bare-metal RISC-V target, and tests on one big-endian target. | M | A |
| PQC-PORT-003 | Endianness is explicit in all encodings. | M | T |
| PQC-PORT-004 | A caller-provided workspace API exists, and worst-case stack per operation is documented and measured. | M | A |
| PQC-PORT-005 | `low-memory` variants exist for operations with large working sets. | S | T |
| PQC-PORT-006 | Platform adapter traits cover entropy, the integrity region, and the state store. Each adapter is a documented operational environment. | M | I |
| PQC-PORT-007 | A C ABI crate exists with unsafe quarantined. | S | I |
| PQC-RES-001 | Algorithm crates `#![forbid(unsafe_code)]`. Unsafe is allowed only in `pqcore-secret`, platform crates, and `ffi`, with an inventory. | M | A |
| PQC-RES-002 | The lokichar flight lint set (deny unwrap, expect, panic, indexing, unchecked arithmetic, `as` casts) applies to core, algorithm, and module crates. | M | A |
| PQC-RES-003 | Flash, RAM, and stack are reported per algorithm per target. | M | A |
| PQC-BLD-001 | Toolchain pinned, `Cargo.lock` committed, reproducible build verified. | M | A |
| PQC-BLD-002 | No third-party crates in the boundary in v1. Exceptions need an ADR and a laboratory-impact note. | M | A |
| PQC-BLD-003 | `cargo xtask verify` runs every gate available. | M | D |
| PQC-BLD-004 | An SBOM and signed release artifacts are produced. | S | D |

### Hardware

| ID | Requirement | Pri | Verif |
|---|---|---|---|
| PQC-HW-001 | `docs/hw/KERNEL_SPEC.md` defines every kernel with bit widths, bounds, latency class, and side-channel class. | M | I |
| PQC-HW-002 | Kernels obey the HW-Rust subset, checked by `cargo xtask hw-lint`. | M | A, I |
| PQC-HW-003 | Bit-exact golden vectors for every kernel are generated from the Rust model and stored in `hw/golden/`. | M | T |
| PQC-HW-004 | `SoftBackend` and `HwBackend` give bit-identical results, tested differentially. | M | T |
| PQC-HW-005 | A co-simulation harness runs the golden vectors against RTL. | S | S |
| PQC-HW-006 | RTL and passing co-simulation exist for Keccak-f and NTT. | S | S |
| PQC-HW-007 | A full ML-KEM or ML-DSA accelerator exists. | X | S |
| PQC-HW-008 | Kernel interfaces reserve a seam for masked or shared representations. | S | I |

### Verification and documentation

| ID | Requirement | Pri | Verif |
|---|---|---|---|
| PQC-VER-001 | Kani proves reduction bounds, NTT index bounds, and codec bounds. | M | P |
| PQC-VER-002 | Every decoder and verify entry point is fuzzed. | M | F |
| PQC-VER-003 | Differential tests run against `pqcore-ref`, independent implementations, and a validated provider. | M | T |
| PQC-VER-004 | Wycheproof vectors run where available. | M | T |
| PQC-VER-005 | Miri runs on host tests, and on all unsafe crates. | S | T |
| PQC-DOC-001 | Evidence is traced by `// REQ: PQC-XXXX-NNN` tags, and `cargo xtask trace` prints the matrix. | M | D |
| PQC-DOC-002 | No document claims validation, certification, or compliance beyond section 15. | M | I |

## 13. Verification strategy

| Layer | Evidence |
|---|---|
| Specification | `pqcore-ref` transcribes the standard. Every optimized path must match it on large seeded corpora. |
| Conformance | ACVP vectors for key generation, encapsulation and decapsulation, signature generation and verification, hashing, DRBG, plus RFC and NIST KATs for LMS and XMSS. NIST's ACVP service has a demo server for development, so check current access terms. |
| Negative testing | Wycheproof-style invalid inputs. FIPS 203 input checks (key length and modulus checks, decapsulation key hash check). ML-DSA malformed signature and hint cases. |
| Proofs | Kani on arithmetic reduction ranges, NTT indices, encoders, and decoders. State bounds and use cover checks so no proof passes vacuously. |
| Fuzzing | Decoders and all verify entry points. They must return errors and never panic. |
| Differential | Against `pqcore-ref`, independent implementations, and the AWS-LC FIPS module as a validated reference oracle. |
| Constant time | Section 10. |
| Hardware | Golden vectors and co-simulation (section 9). |
| Resource | Flash, RAM, stack per algorithm per target, from measurement. |

Agents and contributors never mark their own homework. Proofs, vectors, fuzzing, and scenarios are the gate.

## 14. Roadmap with exit criteria

No dates are given because certification timing is not yours to control.

| Phase | Work | Exit criteria |
|---|---|---|
| 0. Decisions and spikes | ADRs and spikes for boundary and integrity-test mechanism, entropy and DRBG, zeroization approach, hardware route. Contact a laboratory early. | Written ADRs and a laboratory opinion on the integrity-test approach |
| 1. Foundations | types, ct, secret, hash, registry generator, xtask, CI, vector loaders, `pqcore-ref` skeleton | CI green, SHA-3 and SHA-2 pass ACVP vectors |
| 2. ML-KEM | Reference model, implementation, proofs, fuzzing, KATs, differential tests, kernel spec for Keccak-f and NTT | All three parameter sets pass ACVP and differential tests |
| 3. ML-DSA | Same pattern, reusing `pqcore-math` | All three parameter sets pass |
| 4. SLH-DSA | All twelve parameter sets | Vectors pass. Stack and time reported per set |
| 5. LMS and XMSS | Verification first, then signing as non-approved and for the hardware reference | RFC and ACVP vectors pass. State-safety tests pass |
| 6. Module boundary | Lifecycle FSM, self-tests, service indicator, DRBG integration, Security Policy and FSM drafts, `registry-check`, `fips-docs` | Fault-injection scenarios prove Error-state behavior |
| 7. Platforms | std, wasm, bare-metal adapters, measured resources, C ABI | CI matrix green on all targets |
| 8. Laboratory engagement | Boundary freeze on a `validated/` branch, evidence package, submission | Submission accepted by a laboratory. Certificate is outside your control |
| 9. Hardware track | Kernel RTL, co-simulation, backend swap | PQC-HW-005 and 006 pass |

## 15. Claims discipline

- Allowed: "designed to be submitted for FIPS 140-3 validation", "passes the NIST ACVP vectors for X" (with the vector set and date), "differentially tested against a FIPS-validated implementation".
- Not allowed until a certificate exists for that exact module version and operational environment: "FIPS validated", "FIPS compliant", "FIPS certified", "FIPS ready" without qualification.
- Never claim "audited" without a named independent audit report. Never claim "constant-time" without stating how it was checked and on which targets and compilers.
- Algorithm status claims cite the registry row and the date it was checked.

## 16. Risks

| ID | Risk | Mitigation |
|---|---|---|
| R1 | No known precedent for a pure Rust validated module, and the integrity-test mechanism for a Rust binary is unproven | Phase 0 spike, early laboratory conversation, keep the boundary tiny and statically linked |
| R2 | Validation cost and queue time | Treat as a separate funded milestone, seek a sponsor, keep the design validation-ready regardless |
| R3 | Standards move (FN-DSA, HQC, the SP 800-208 revision, implementation guidance) | Registry as data, re-check statuses, ADRs for each change |
| R4 | Software constant-time is compiler and target dependent | Rules, types, multiple checks, honest threat model statement |
| R5 | Hardware translation expectations exceed what tools do automatically | Ladder with exit criteria, route chosen by spike, stretch goals labeled |
| R6 | Large stack and memory use on embedded targets | Workspace API, low-memory variants, measured budgets |
| R7 | Owned-code policy (no third-party crates) increases effort | Accept for the boundary, allow vetted crates outside it under the dependency policy |
| R8 | Scope: seven algorithm families plus hardware is large | Build in phase order, keep every phase shippable, defer hardware stretch items |

## 17. Open decisions

| ID | Decision | Notes |
|---|---|---|
| D-P1 | Project name and license | Check collisions. License affects sponsorship and distribution of a validated module. |
| D-P2 | DRBG: HMAC_DRBG first, or CTR_DRBG with AES | HMAC_DRBG avoids implementing AES in v1 |
| D-P3 | Zeroization: own volatile code in `pqcore-secret`, or a vetted crate | Own code keeps the boundary owned. A crate needs laboratory review. |
| D-P4 | Integrity-test mechanism for Rust binaries | Linker-section markers versus whole-image check. Needs a laboratory opinion. |
| D-P5 | First validated operational environment | Pick one platform adapter to validate first, not all |
| D-P6 | Hardware route (A, B, C) | Decide after the Keccak-f and NTT spike |
| D-P7 | Default parameter sets exposed in the simple API | Make the choice explicit, do not hide it behind a default |
| D-P8 | Whether lokichar adopts pqcore as its flight verify backend | Only after pqcore passes the dependency policy gates and the lokichar spike |

## 18. Relation to lokichar

- The lokichar `Verifier` trait becomes a thin adapter over the `pqcore-module` verify services, once pqcore passes lokichar's dependency gates (G1 to G12) and spike.
- Until then, the candidates in lokichar's DEPENDENCIES.md stay candidates, and pqcore's own `pqcore-ref` and differential harness can serve as an additional oracle for that spike.
- The AWS-LC validated provider remains the reference oracle for both projects (lokichar ADR-0004).
- Shared standards: lint set, `// REQ:` tags, ADRs, DECISIONS log, evidence-first rules, claims discipline.

## 19. Conventions

- Requirement tags: `// REQ: PQC-ALG-001` on every test, proof, fuzz target, vector run, and co-simulation.
- Errors are typed enums. No strings. No panics in the core, algorithm, or module crates.
- Arithmetic on lengths, indices, and counters from untrusted data uses checked or saturating operations.
- Each public item documents the invariant it maintains and, for secret-handling items, its zeroization behavior.
- Docs style: plain human language, structured, no em dashes.

## 20. Sources checked (re-verify before relying on them)

Facts below were read from public pages on 2026-12-18.

- NIST CSRC stateful hash-based signatures project and SP 800-208 announcement: SP 800-208 approves LMS, XMSS, and the multi-tree variants, approved parameter sets use SHA-256 or SHAKE256 with 192-bit or 256-bit outputs, key and signature generation must be in hardware modules that do not export secret keying material, and NIST is working on a revision that would enable key export.
- RFC 10033, "Hash-Based Signatures: State and Backup Management", informational, September 2026.
- FIPS 206 and HQC status: a secondary source dated 10 December 2026 reports that no FIPS 206 initial public draft has been published, that HQC (planned FIPS 207) is still in development, and that SP 800-227 on KEM guidance was published in September 2025. Confirm against NIST's own pages.
- Adams Bridge: IACR ePrint 2026/256 and the CHIPS Alliance Caliptra documentation describe an open-source ML-DSA and ML-KEM accelerator under Apache 2.0 with masking and shuffling countermeasures, integrated in Caliptra 2.x.
- RustHDL and RHDL (Rust subset to Verilog) and the experimental `rust_hls` crate (Rust to LLVM IR to Bambu HLS).
- Not verified in this session: current CMVP implementation guidance on self-tests, the exact integrity-test options a laboratory will accept for a Rust binary, and ACVP supported algorithm lists. Verify these in Phase 0.
