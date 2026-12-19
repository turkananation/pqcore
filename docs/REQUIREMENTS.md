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
| PQC-FIPS-005 PCTs | planned, gap | ML-KEM key generation is exposed through `Operational`, but no pairwise consistency test is implemented; required before an approved-mode claim |
| PQC-FIPS-006 indicator | implemented | `ServiceOutput` on every crypto service; all `NonApproved` |
| PQC-FIPS-007 non-approved separation | implemented | Experimental crates outside boundary; registry gating |
| PQC-FIPS-008 failure behavior | implemented | `fail()` zeroizes then latches; tested |
| PQC-FIPS-009 DRBG/entropy | partial | HMAC_DRBG inside boundary; checked entropy adapter, health tests, conditioning, QRNG/mobile/Windows callbacks, and module-boundary seeding tests added. Source quality is platform-assessed; no SP 800-90B validation |
| PQC-FIPS-010 zeroization | partial | `SecretBytes`, `Zeroizing`, volatile sponge/HMAC-pad/SHA-2/ML-KEM intermediate scrubbing; module-wide error-path audit remains incomplete |
| PQC-FIPS-011 on-demand test | implemented | `Operational::self_test` |
| PQC-FIPS-012 docs checked | partial | `docs/fips/` drafts + generated algorithm table; not a validated package |
| PQC-FIPS-013 frozen branches | planned | No validated branch exists |
| PQC-FIPS-014 stable API | implemented | No internal re-exports from the module |
| PQC-ALG-001 ML-KEM | implemented locally | ML-KEM-512/768/1024; 3000/3000 Dart `pqcrypto` KAT records and 240 ACVP-style cases pass; validation and implicit-rejection tests; module services return `NonApproved`; registry rows `draft` |
| PQC-ALG-002 ML-DSA | implemented locally | ML-DSA-44/65/87 with pure, internal, and HashML-DSA entry points, context strings, and all 12 pre-hash OIDs; byte-exact against the Dart KAT corpus; module services, CASTs, and PCTs; registry rows `draft` |
| PQC-ALG-003..004 | scaffolded | SLH-DSA, LMS, XMSS return typed `Unsupported` |
| PQC-ALG-007 ACVP/KATs | partial | ML-KEM passes the checked-in Dart ACVP-style corpus and KATs; no NIST ACVP session or certificate exists for any algorithm |
| PQC-ALG-005 hardware restriction | implemented structurally | Software signing is absent from the stateful trait |
| PQC-ALG-006 owned hash | implemented | SHA-224/256/384/512, SHA-512/224/256, SHA3-224/256/384/512, SHAKE128/256 with incremental output, HMAC-SHA256/512 |
| PQC-ALG-008 typed/id dispatch | partial | Typed traits exist; registry id lookup exists; no algorithm dispatch match yet |
| PQC-ALG-009 experimental | implemented | FN-DSA and HQC crates outside boundary |
| PQC-REG-001..004 | implemented | `registry/algorithms.toml`, `xtask registry-{generate,check}`, FIPS table |
| PQC-STH-001..003 | scaffolded | `StateStore` trait; no software signer; index safety lives in the sibling `pqfoundry` repository |
| PQC-CT-001..005 | partial | CT helpers, secret types, variable-time inventory; no dynamic timing or ctgrind run |
| PQC-PORT-001..007 | partial | `no_std` core; workspace buffers; Unix/wasm/bare-metal plus Android/iOS/Windows callback adapters; C ABI; aarch64 cross-check passes. Gaps: no aarch64 execution, no Windows host build, no mobile/QRNG hardware, no low-memory variants, stack not measured |
| PQC-RES-001..002 | implemented | Unsafe inventory script, 60-line clippy, no `as` casts, no unchecked arithmetic |
| PQC-RES-003 resources | partial | RISC-V `.text` budgets for hash/math/module; no per-algorithm flash/RAM/stack report |
| PQC-BLD-001..004 | partial | Pin, lock, xtask verify; SBOM and signed releases are not done |
| PQC-HW-001..008 | partial | Kernel spec and ML-KEM kernel trait; portable and lane-structured SIMD software backends are bit-identical by differential test; no RTL, co-simulation, or masked implementation |
| PQC-VER-001..005 | partial | Kani ML-KEM kernel and FIPS 202 sponge proofs; fuzz targets; 3000 ML-KEM KAT records; NIST FIPS 202 corpus; hash differential oracles; no Wycheproof, Miri, or dynamic timing run |
| PQC-DOC-001..002 | partial | Requirement tags in tests; claim boundary enforced by review |

Nothing in this table is a certification claim. See `docs/RESULTS.md` for the
evidence actually produced.
