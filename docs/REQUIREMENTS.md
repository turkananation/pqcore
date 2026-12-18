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
| PQC-FIPS-004 CASTs | implemented | Six CASTs, failure latches `Error` |
| PQC-FIPS-005 PCTs | planned | No key-generation service yet |
| PQC-FIPS-006 indicator | implemented | `ServiceOutput` on every crypto service; all `NonApproved` |
| PQC-FIPS-007 non-approved separation | implemented | Experimental crates outside boundary; registry gating |
| PQC-FIPS-008 failure behavior | implemented | `fail()` zeroizes then latches; tested |
| PQC-FIPS-009 DRBG/entropy | partial | HMAC_DRBG inside boundary; entropy quality is platform-assessed |
| PQC-FIPS-010 zeroization | partial | `SecretBytes`, `Zeroizing`; HMAC pads not explicitly scrubbed |
| PQC-FIPS-011 on-demand test | implemented | `Operational::self_test` |
| PQC-FIPS-012 docs checked | partial | `docs/fips/` drafts + generated algorithm table; not a validated package |
| PQC-FIPS-013 frozen branches | planned | No validated branch exists |
| PQC-FIPS-014 stable API | implemented | No internal re-exports from the module |
| PQC-ALG-001..004, 007 | scaffolded | Hash is real; ML-KEM/ML-DSA/SLH-DSA/LMS/XMSS return typed `Unsupported`; no ACVP corpus |
| PQC-ALG-005 hardware restriction | implemented structurally | Software signing is absent from the stateful trait |
| PQC-ALG-006 owned hash | implemented | SHA-256/512, SHA3-256/512, SHAKE128/256, HMAC |
| PQC-ALG-008 typed/id dispatch | partial | Typed traits exist; registry id lookup exists; no algorithm dispatch match yet |
| PQC-ALG-009 experimental | implemented | FN-DSA and HQC crates outside boundary |
| PQC-REG-001..004 | implemented | `registry/algorithms.toml`, `xtask registry-{generate,check}`, FIPS table |
| PQC-STH-001..003 | scaffolded | `StateStore` trait; no software signer; index safety lives in the sibling `pqfoundry` repository |
| PQC-CT-001..005 | partial | CT helpers, secret types, variable-time inventory; no dynamic timing or ctgrind run |
| PQC-PORT-001..007 | partial | `no_std` core; workspace buffers; platform adapters; C ABI. Low-memory variants and big-endian testing are gaps |
| PQC-RES-001..002 | implemented | Unsafe inventory script, 60-line clippy, no `as` casts, no unchecked arithmetic |
| PQC-RES-003 resources | planned | No flash/RAM/stack report yet |
| PQC-BLD-001..004 | partial | Pin, lock, xtask verify; SBOM and signed releases are not done |
| PQC-HW-001..008 | partial | Kernel spec, golden vectors, backend seam; no RTL, co-simulation, or masked implementation |
| PQC-VER-001..005 | partial | Kani reduction/sponge proofs; fuzz targets; differential hashes; no Wycheproof or Miri run |
| PQC-DOC-001..002 | partial | Requirement tags in tests; claim boundary enforced by review |

Nothing in this table is a certification claim. See `docs/RESULTS.md` for the
evidence actually produced.
