# Threat model

## Assets

- Module SSPs: DRM key/value state, seed material, PUF-derived secrets.
- Signing-index state (never reuse an LMS/XMSS leaf).
- Module integrity image and its expected digest.
- Registry approval data and the truthfulness of the service indicator.
- Custodian approvals and the audit chain.
- The C ABI handle space.

## Adversaries and failure sources

| Source | Capability |
| --- | --- |
| Malicious C caller | Arbitrary handles, pointers, lengths, approvals |
| Malformed data | Arbitrary DER, wire frames, descriptors, hashes |
| Faulty hardware | Entropy failure, power loss, OTP tearing, bus faults |
| Compromised custodian | Forged or duplicated approvals |
| Compiler/optimizer | Breaks naive constant-time code |
| Supply chain | Vulnerable or malicious dependency |
| Operator error | Skipping initialization, clearing fault evidence |

Physical attackers (probing, power analysis, fault injection) are out of scope.

## Trust boundaries

| Boundary | Threats | Mitigations | Residual |
| --- | --- | --- | --- |
| C caller -> FFI | Null/dangling pointers, forged handles, huge lengths | Null checks, `usize::try_from`, generation-checked handles, `unsafe` contracts | Invalid non-null pointers remain UB |
| External image -> integrity test | Bypass, wrong expected digest | Mandatory FSM transition before any service, constant-time compare | Expected digest provisioning is external |
| Entropy -> DRBG | Predictable or stalled entropy | Typed failure, minimum length, DRBG reseed counter | Entropy quality is the platform's assessment |
| Registry -> service indicator | Non-approved algorithm reported approved | Indicator derived from registry approval; no approved rows without evidence | Registry data could be edited; reviewed by `registry-check` |
| Secret memory | Copies, debug leaks, no zeroization | `SecretBytes`, no `Debug`/`Eq`/`Index`, volatile zeroization, `Zeroizing` | Hardware/OS copies out of scope |
| Index -> OTP | Reuse after power loss | Advance-before-use, no decrement, bounded power-loss tests | Real eFuse behavior unvalidated |
| Approvals -> quorum | Duplicate signer, wrong transcript | Distinct-signer counting, digest binding | Verifier implementation is external |
| Audit log | Tampering | SHA3-256 chain recomputation | No external anchor |

## Out of scope

- Side-channel and fault-injection attacks.
- Compromised host OS, allocator, compiler, or toolchain.
- Cryptanalysis of the underlying standards.
- Real PUF/OTP/silicon behavior.

## Residual risk summary

The catastrophic risks are index reuse, key retention, and an attestation-verification bypass. Each is mitigated in software and each depends on hardware or an external verifier that this repository cannot validate.
