# Algorithm planning notes

Status: **planning only.** Nothing in this directory is code, evidence of
validation, or a security claim. These documents plan how a new algorithm
would follow the same path ML-KEM, ML-DSA, and SLH-DSA already took in this
repository. Registry rows stay `draft` until real external evidence exists,
and no algorithm here is certified, validated, or approved.

## Index

| Algorithm | Plan | Standard status (2026-12-20) | Registry rows | Crate today | Official corpus |
| --- | --- | --- | --- | --- | --- |
| FN-DSA (Falcon) | [FN_DSA.md](FN_DSA.md) | FIPS 206, no public draft found | 21 `FN-DSA-512`, 22 `FN-DSA-1024` | `pqcore-fndsa` implemented experimental | Falcon round-3 KATs pinned; no ACVP; no Wycheproof |
| HQC | [HQC.md](HQC.md) | FIPS 207 planned; HQC selected March 2025 | 23 `HQC-128`, 24 `HQC-192`, 25 `HQC-256` | `pqcore-hqc` experimental stub | HQC v5.1 KATs pinned; no ACVP; no Wycheproof |
| FrodoKEM | [FRODOKEM.md](FRODOKEM.md) | ISO/IEC 18033-2:2006/Amd 2:2026; NIST round 3 alternate, not selected; **non-approved** | none yet; target 3 `draft` rows | planned `pqcore-frodokem` (outside the approved boundary) | Full 12-file KAT corpus pinned; no ACVP; no Wycheproof |
| LMS/HSS + XMSS/XMSS^MT | [LMS_XMSS.md](LMS_XMSS.md) | SP 800-208 final (Oct 2020), RFC 8554, RFC 8391, RFC 9858; keygen/signing hardware-restricted | 19 `LMS-SHA256-M32-H10`, 20 `XMSS-SHA2-256-H10` (representative; full approved list pending) | `pqcore-lms`, `pqcore-xmss` verification scaffolds | LMS ACVP pinned (87 cases); RFC 8554 App. F and RFC 9858 App. A; no XMSS corpus located |

Cross-cutting plan (not an algorithm):

| Plan | Scope | Status |
| --- | --- | --- |
| [PLATFORMS.md](PLATFORMS.md) | Native integration of the built binaries/libraries: Linux, Windows, macOS, iOS, Android, bare metal, WebAssembly, and release engineering | planning only; no platform artifact exists, is executed, or is validated |

ML-KEM, ML-DSA, and SLH-DSA already have implementations and evidence maps in
`docs/TESTING.md`, `docs/RESULTS.md`, and `docs/BENCHMARKS.md`; they do not
need planning documents. The plans here cover algorithms that are not
standardized by NIST; FrodoKEM has an ISO standard but is not a FIPS
algorithm.

## The golden path these plans follow

1. Typed parameter-set markers and exact size metadata.
2. A portable, `no_std`, allocation-free engine implementing the standard.
3. Official KAT/ACVP corpora executed in full, plus Wycheproof when it
   exists, plus negative and tampered cases.
4. A backend-neutral kernel trait, a separate safe SIMD/backend crate, and
   bit-identical differential tests.
5. A hardware accelerator boundary with a software reference accelerator.
6. Constant-time evidence: ctgrind, Callgrind counts, multi-target
   disassembly review, and an honest variable-time inventory.
7. Deterministic Callgrind benchmarks and informational wall-clock medians.
8. Documents, evidence maps, and only then a registry/promotion decision.

## Shared conventions

### Claim boundary

Every document and crate says the same thing: the code is *implemented for
future FIPS 140-3 validation*, not validated or certified. Passing KATs is
evidence of algorithm behavior, not an ACVP validation or a CMVP status.
"FIPS ready" is never claimed without that qualification.

### Registry is data

`registry/algorithms.toml` is the single source of truth for ids, names,
standards, security categories, and approval. A row may become `approved`
only when every listed evidence file exists; `cargo xtask registry-check`
enforces it. New algorithms keep `security_category = 0` until the final
standard decides it. Registry names may differ from a specification's names
(for example `HQC-128` vs `HQC-1`); the mapping is documented, and renaming is
a separate reviewed change.

### Reuse tiers

| Tier | Crates | Reused for |
| --- | --- | --- |
| Types | `pqcore-types` | `ParameterSet`, `Kem`, `Signature`, `Rbg`, `AlgId`, typed errors |
| Constant time | `pqcore-ct` | Masks, selects, `eq_bytes`, optimization barriers |
| Secrets | `pqcore-secret` | `SecretBytes`, volatile zeroization |
| Hashing | `pqcore-hash` | SHA-2, SHA-3, SHAKE, HMAC |
| Math | `pqcore-math` | Modular/NTT helpers where they fit; not forced onto binary codes |
| Boundary | `pqcore-module` | Services, lifecycle, CASTs, PCTs, indicator |

Algorithm crates live in `crates/algos/`. Until the standard is final they
stay under `crates/algos/experimental/`, outside the cryptographic boundary
and unreachable from `pqcore-module` (PQC-ALG-009). A promotion moves the
crate, adds module services, CASTs, and PCTs, and is a separate decision.

### Kernel and backend layering

- The portable kernel trait lives in the algorithm crate (`kernel.rs`) and is
  the reference contract. It is `no_std`, allocation-free, and returns
  `Result` so accelerators can report typed failures.
- A SIMD/backend crate lives under `crates/simd/`, forbids `unsafe`, uses no
  architecture intrinsics or assembly, and is structured in fixed lanes or
  multi-buffer groups so compilers can auto-vectorize.
- The contract is **bit-identical**, not approximate: every coefficient,
  byte, and (for floating point) every `f64` bit pattern must match the
  portable kernel. Differential tests are mandatory before any benchmark.
- Hardware boundaries live in `crates/platform/pqcore-hw-backend/`
  (`fndsa.rs`, `hqc.rs`, alongside `mldsa.rs` and `slhdsa.rs`). Each has an
  operation enum, an accelerator trait, an adapter implementing the kernel
  trait, and a bit-identical software accelerator for tests.
- `KernelRepresentation::Plain` is the only supported representation.
  `KernelRepresentation::Masked` is reserved and always rejected with
  `Unsupported`.

### Acceleration claim rule

No speedup, code-size, hardware-acceleration, or side-channel claim exists
until it is measured and recorded. A backend is merged with differential
tests; a benchmark entry is added only after the backend passes them; a
hardware interface is merged only with the software accelerator and the
`Masked` rejection test. "hw-software" means the interface running a software
reference, never real silicon.

### Masking rule

A masked representation is a research and engineering project, not a stub.
The seam exists so a future design has an interface. **A function that
rejects `Masked` is not a masked implementation**, must never be described as
one, and must never report a masked service indicator. Both plans include a
masking analysis explaining why first-order masking is hard for that
algorithm and what leakage evaluation would be required.

### Constant-time evidence

- `verification/ct/VARIABLE-TIME.md` lists every intentionally variable-time
  operation with location, reason, and justification.
- ctgrind scenarios taint secret inputs and must avoid known variable-time
  paths. A scenario that taints a documented rejection loop fails by design
  and proves nothing.
- Callgrind Ir/Bc/Bi counts are compared across secret classes for gated
  scenarios; scenarios with intentional variability are recorded, not gated.
- Multi-target disassembly review covers x86_64, aarch64, thumbv7em, and
  riscv32imac through `scripts/ct-disasm.sh` and `verification/ct-cross`.
- None of this is a proof. Equal counts do not rule out a data-dependent
  branch that takes the same path for the sampled inputs, and none of it
  models caches, branch predictors, speculation, power, or EM.

### Corpora and provenance

A corpus is imported only when its origin, license, and version are known.
Each `testdata/<algorithm>/README.md` records origin, license, SHA-256 of
every file, field format, and the consuming harness. KAT runners execute
every record, never a sample, and fail on missing fields, unknown fields,
duplicate counts, truncated vectors, or a count mismatch. Planning documents
pin URLs and hashes but do not copy large corpora into the repository.

### Testing and Kani

Tests live in `<crate>/tests/`; production sources contain no inline test
modules. Every test carries a `// REQ: PQC-...` tag. Kani harnesses live in
`<crate>/kani/proofs.rs` and cover bounded integer properties only; full
algorithm, floating-point, rejection-loop, and cryptographic-security proofs
are expected to be intractable and are recorded as such rather than faked.

### Benchmarks

Deterministic Callgrind `Ir`/`Bc`/`Bi` counts are the comparable metric,
measured inside a collection window. Wall-clock results are release-build
medians over at least 25 batches after warmup, with a distribution-free 95%
interval, and are informational on shared hosts. **No wall-clock result gates
CI.** Results are recorded in `docs/BENCHMARKS.md` when they exist; planning
documents contain no invented numbers.

### Milestones

Both plans use the same milestone spine:

| Milestone | Meaning |
| --- | --- |
| M0 Scaffold | Typed stubs, parameter metadata, registry consistency, no claims |
| M1 Core | Arithmetic, codecs, and the decodable/verifiable core with property tests |
| M2 KAT | Full official corpus passes byte-for-byte, plus negative cases |
| M3 Backend | Kernel trait, SIMD/backend crate, differential tests, benchmark record |
| M4 Hardware boundary | Plain-only accelerator seam, Masked rejection, software reference |
| M5 CT evidence | ctgrind, gated Callgrind counts, disassembly review, variable-time inventory |
| M6 Docs | Measured results recorded, evidence map, promotion decision, registry untouched without external evidence |

### Naming

- Registry and Rust marker names stay stable once assigned.
- Specification names are quoted exactly and mapped in one table.
- Files use `snake_case`; documents use the algorithm's common spelling
  (`FN_DSA.md`, `HQC.md`).

## What is deliberately absent

- No algorithm code in this directory.
- No claimed ACVP or CAVP results: neither FN-DSA nor HQC has an ACVP JSON
  corpus in `usnistgov/ACVP-Server` as of 2026-12-20.
- No Wycheproof vectors for either algorithm (checked against the C2SP
  repository tree on 2026-12-20).
- No public FIPS 206 or FIPS 207 draft was found as of 2026-12-20; the plans
  isolate what the drafts may change.
- No masked or hardware implementation, and no claim that the interfaces
  would provide one.
