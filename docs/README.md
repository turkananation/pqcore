# PQCore documentation index

Start with the repository [README](../README.md) for status, crate map,
commands, and the claim boundary. PQCore is designed to be submittable for
FIPS 140-3 validation; it is not validated, certified, or compliant, and no
document here changes that.

## Start here

| Document | What it answers |
| --- | --- |
| [REQUIREMENTS.md](REQUIREMENTS.md) | Requirement status by area |
| [TESTING.md](TESTING.md) | Where tests, proofs, corpora, and evidence live, plus placement rules |
| [RESULTS.md](RESULTS.md) | Recorded gate results, environment, and the Kani harness tally |
| [DEPENDENCIES.md](DEPENDENCIES.md) | Dependency inventory |
| [DEPENDENCY_POLICY.md](DEPENDENCY_POLICY.md) | What may be depended on and why |

## Architecture and design

| Document | What it covers |
| --- | --- |
| [FIPS202.md](FIPS202.md) | Keccak-f[1600], SHA-3, and SHAKE plan |
| [ENTROPY.md](ENTROPY.md) | Entropy architecture: QRNG, TRNG, mobile OS CSPRNG |
| [ZEROIZATION.md](ZEROIZATION.md) | Zeroization audit (PQC-FIPS-010) |
| [adr/](adr/) | Accepted architecture decisions (boundary typestate, DRBG, zeroization, integrity, host tooling, shared ABI) |
| [trades/](trades/) | Trade studies feeding open decisions (hardware route, validation cost) |

## Security

| Document | What it covers |
| --- | --- |
| [THREAT_MODEL.md](THREAT_MODEL.md) | Adversaries, assets, and trust boundaries |
| [SECURITY_ARGUMENT.md](SECURITY_ARGUMENT.md) | ML-KEM argument map and proof obligations: an argument, not a proof |
| [CT_REVIEW.md](CT_REVIEW.md) | Constant-time review checklist |
| [../verification/ct/VARIABLE-TIME.md](../verification/ct/VARIABLE-TIME.md) | Inventory of intentionally variable-time operations |

## Verification and evidence

| Document | What it covers |
| --- | --- |
| [RESULTS.md](RESULTS.md) | Recorded passes and the environment that produced them |
| [BENCHMARKS.md](BENCHMARKS.md) | Deterministic Callgrind counts and informational wall-clock medians; not a performance claim |
| [BENCHMARKS_KECCAK.md](BENCHMARKS_KECCAK.md) | Keccak and SP 800-185 benchmark records |
| [TESTING.md](TESTING.md) | Evidence map per algorithm and per gate |

## FIPS 140-3 boundary (drafts)

| Document | What it covers |
| --- | --- |
| [FIPS_BOUNDARY.md](FIPS_BOUNDARY.md) | The `pqcore-module` boundary and what is inside it |
| [fips/security-policy.md](fips/security-policy.md) | Draft Security Policy |
| [fips/finite-state-model.md](fips/finite-state-model.md) | Draft finite state model |
| [fips/services.md](fips/services.md) | Draft service table |
| [fips/self-tests.md](fips/self-tests.md) | Draft self-test table |
| [fips/ssp.md](fips/ssp.md) | Draft SSP table |
| [fips/algorithm-table.md](fips/algorithm-table.md) | Generated algorithm table |

These are drafts toward a future submission. There is no certificate, no
CMVP status, and no approved algorithm row.

## Hardware

| Document | What it covers |
| --- | --- |
| [HARDWARE_TOOLCHAIN.md](HARDWARE_TOOLCHAIN.md) | Required tools, why each is needed, and installation |
| [hw/KERNEL_SPEC.md](hw/KERNEL_SPEC.md) | Kernel interface specification (PQC-HW-001) |

## Planning

| Document | What it covers |
| --- | --- |
| [planning/README.md](planning/README.md) | Index and shared conventions for algorithm and platform plans |
| [planning/FN_DSA.md](planning/FN_DSA.md), [planning/HQC.md](planning/HQC.md), [planning/FRODOKEM.md](planning/FRODOKEM.md), [planning/LMS_XMSS.md](planning/LMS_XMSS.md) | Per-algorithm plans: status, corpora, milestones, claim rules |
| [planning/PLATFORMS.md](planning/PLATFORMS.md) | Native platform and release engineering plan |
| [planning/INTEGRATION_ROADMAP.md](planning/INTEGRATION_ROADMAP.md), [planning/INTEGRATION_DECISIONS.md](planning/INTEGRATION_DECISIONS.md) | Cross-repository integration plan and decisions |
| [planning/HARDWARE_ENABLEMENT.md](planning/HARDWARE_ENABLEMENT.md) | Hardware enablement plan |
| [planning/TUI_PLAN.md](planning/TUI_PLAN.md) | Terminal UI plan |

Planning documents describe intent. They are not code, evidence, or a
validation claim.

## Development

| Document | What it covers |
| --- | --- |
| [MCP.md](MCP.md) | Development MCP setup |
| [RELEASING.md](RELEASING.md) | Release pipeline: jobs, tag-on-main rule, approval, dry-run, artifacts |

The original scaffold and phase plan is [`../PQCORE_SCAFFOLD.md`](../PQCORE_SCAFFOLD.md);
open work is tracked in [`../TODO.md`](../TODO.md).
