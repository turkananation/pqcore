# Requirements status

The authoritative requirement table is `PQCORE_SCAFFOLD.md` (kept in this
repository). This file records what is actually implemented in this pass.

Legend: **implemented** = code and tests exist; **partial** = some evidence,
named gap; **scaffolded** = structure and typed stubs exist, no algorithm;
**planned** = not started.

| Group | Status | Evidence and gaps |
| --- | --- | --- |
| PQC-FIPS-001 boundary | partial | Only `pqcore-module` exposes services; no independent A/I audit |
| PQC-FIPS-002 lifecycle | implemented | `Module` FSM + `Operational` typestate, unit tests |
| PQC-FIPS-003 integrity | partial | Streaming SHA-256 region; final CMVP mechanism open (D-P4) |
| PQC-FIPS-004 CASTs | implemented | Twenty CASTs (SHA-224/256/384/512, SHA-512/224, SHA-512/256, all six FIPS 202 variants, HMAC-SHA256, HMAC_DRBG, ML-KEM-512/768/1024, ML-DSA-44/65/87); failure latches `Error`. Local evidence only, not CMVP validation |
| PQC-FIPS-005 PCTs | implemented locally | ML-KEM keygen encapsulates/decapsulates with the new key; ML-DSA keygen signs/verifies with the new key; a PCT failure latches `Error`. Local evidence only, not CMVP validation |
| PQC-FIPS-006 indicator | implemented | `ServiceOutput` on every crypto service; all `NonApproved` |
| PQC-FIPS-007 non-approved separation | implemented | Experimental crates outside boundary; registry gating |
| PQC-FIPS-008 failure behavior | implemented | `fail()` zeroizes then latches; tested |
| PQC-FIPS-009 DRBG/entropy | partial | HMAC_DRBG inside boundary; checked entropy adapter, health tests, conditioning, QRNG/mobile/Windows callbacks, and module-boundary seeding tests added. Source quality is platform-assessed; no SP 800-90B validation |
| PQC-FIPS-010 zeroization | implemented | `SecretBytes`, volatile sponge/HMAC-pad/SHA-2/ML-KEM/ML-DSA scrubbing; RAII ML-DSA wrappers and ML-KEM work-struct `Drop`; output-slice scrubbing on DRBG, entropy, module, and failed-signing error paths; full crate audit documented in `docs/ZEROIZATION.md` (local code/test evidence; register/OS/hardware copies remain out of scope) |
| PQC-FIPS-011 on-demand test | implemented | `Operational::self_test` |
| PQC-FIPS-012 docs checked | partial | `docs/fips/` drafts + generated algorithm table; not a validated package |
| PQC-FIPS-013 frozen branches | planned | No validated branch exists |
| PQC-FIPS-014 stable API | implemented | No internal re-exports from the module |
| PQC-ALG-001 ML-KEM | implemented locally | ML-KEM-512/768/1024; 3000/3000 Dart `pqcrypto` KAT records, 240 ACVP-style cases, and 1698 Wycheproof cases pass; validation and implicit-rejection tests; module services return `NonApproved`; registry rows `draft` |
| PQC-ALG-002 ML-DSA | implemented locally | ML-DSA-44/65/87 with pure, internal, HashML-DSA, and externalMu entry points, context strings, and all 12 pre-hash OIDs; Dart KAT checks, 615 ACVP-style cases, and 1138 Wycheproof cases pass; module services, CASTs, and PCTs; registry rows `draft` |
| PQC-ALG-003 SLH-DSA | implemented locally | SLH-DSA (FIPS 205) for all 12 parameter sets with pure and HashSLH-DSA APIs and context strings; the full NIST ACVP sample corpus (120 keyGen, 624 sigGen, 504 sigVer) passes via `pqcore-vectors`; registry rows `draft` |
| PQC-ALG-004 LMS/XMSS | implemented locally | LMS/HSS and XMSS/XMSS^MT for all SP 800-208 parameter sets; verification is the approved-software-service candidate, key generation and signing are a non-approved development feature (SP 800-208 hardware restriction); registry rows `draft` |
| PQC-ALG-007 ACVP/KATs | partial | ML-KEM, ML-DSA, and SLH-DSA pass the checked-in ACVP-style corpora and KATs; no NIST ACVP session or certificate exists for any algorithm |
| PQC-ALG-005 hardware restriction | implemented structurally | Software signing is absent from the stateful trait |
| PQC-ALG-006 owned hash | implemented | SHA-224/256/384/512, SHA-512/224/256, SHA3-224/256/384/512, SHAKE128/256 with incremental output, HMAC-SHA256/512 |
| PQC-ALG-008 typed/id dispatch | partial | Typed traits exist; registry id lookup exists; no algorithm dispatch match yet |
| PQC-ALG-009 experimental | implemented | FN-DSA and HQC crates outside boundary |
| PQC-REG-001..004 | implemented | `registry/algorithms.toml`, `xtask registry-{generate,check}`, FIPS table |
| PQC-STH-001..003 | scaffolded | `StateStore` trait; no software signer; index safety lives in the sibling `pqfoundry` repository |
| PQC-CT-001..005 | partial | CT helpers, secret types, branchless Kani proofs, ctgrind (45 scenarios x debug/release), Callgrind instruction/branch-count comparison (21 gated scenarios), Miri kernel subset, variable-time inventory, multi-target static disassembly review (recorded in `docs/CT_REVIEW.md` for commit `c91eeef`; not a proof), informational Welch timing harness; no timing proof |
| PQC-PORT-001..007 | partial | `no_std` core; 29 crates in the portability matrix; Unix/wasm/bare-metal plus Android/iOS/Windows callback adapters; C ABI; aarch64 cross-check passes. Gaps: no aarch64 execution, no Windows host build, no mobile/QRNG hardware, no low-memory variants |
| PQC-RES-001..002 | implemented | Unsafe inventory script, 60-line clippy, no `as` casts, no unchecked arithmetic |
| PQC-RES-003 resources | partial | RISC-V `.text` budgets for hash/math/module; ML-KEM worst-case stack measured against the 64 KiB normative embedded budget; no full per-algorithm flash/RAM report |
| PQC-BLD-001..004 | partial | Pin, lock, xtask verify, reproducible FFI build, commit-checked SBOM (`sbom/pqcore.spdx`) and SBOM freshness gate; signed releases are not done |
| PQC-HW-001..008 | partial | Kernel spec; ML-KEM, ML-DSA, SLH-DSA, Keccak, HQC, FN-DSA, LMS, and XMSS kernel traits with portable, lane-structured SIMD, and hardware-boundary software backends that are bit-identical by differential test; only `Plain` supported, `Masked` reserved and rejected. No RTL, co-simulation, or masked implementation |
| PQC-VER-001..005 | partial | 84 Kani harnesses defined and locally gated (math 9 incl. 7 ML-KEM kernels, hash 6, ct 8, secret 3, ML-DSA 28, SLH-DSA 16, HQC 5 with `-Z stubbing`, FN-DSA 2, LMS 4, XMSS 3); 20 fuzz targets; 3000 ML-KEM KAT and 240 ACVP-style records; 615 ML-DSA ACVP-style cases; Wycheproof ML-KEM 1698 and ML-DSA 1138 cases; HQC 300 KAT records; SLH-DSA 1,248 ACVP sample cases; Miri all selected steps; ctgrind; informational timing; FIPS 202 corpus; hash differential oracles; no NIST validation |
| PQC-DOC-001..002 | partial | Requirement tags in tests; claim boundary enforced by review |

Nothing in this table is a certification claim. See `docs/RESULTS.md` for the
evidence actually produced.
