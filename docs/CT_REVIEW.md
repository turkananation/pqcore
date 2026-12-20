# Constant-time review checklist (PQC-CT-001, PQC-CT-005)

Status: **process checklist, not a proof.** Dynamic evidence lives in
`verification/ct/`; this document covers the manual review step that no tool
fully replaces.

## Evidence stack

| Layer | Tool | What it establishes |
| --- | --- | --- |
| Source rules | `pqcore-ct`, review | Branch-free masks/selects; no secret-dependent indices |
| Mask identities | Kani (`pqcore-ct/kani`) | Equality, less-than, select, and `eq_bytes` are correct for all inputs |
| Branch flow | ctgrind (`scripts/check-ctgrind.sh`) | No conditional jump or address depends on marked secret bytes in the exercised scenarios (31 scenarios x debug/release, 62 Valgrind runs) |
| Instruction/branch counts | `scripts/check-ct-counts.sh` | Callgrind with branch simulation: identical Ir/Bc/Bi across secret classes for 10 gated scenarios; 4 recorded but not gated (`mldsa-expand-mask`, `mldsa-keygen`, `mldsa-sign`, `mldsa-verify`). Dynamic evidence for exercised inputs, not a proof |
| UB / provenance | Miri (`scripts/check-miri.sh`) | No undefined behavior in the documented subset |
| Timing | `verification/ct` timing binary | Informational Welch t statistic; noisy, never a proof |
| Codegen | This checklist | Human review of the emitted instructions for secret paths |

## Leakage model

The adversary considered here observes the instruction and branch trace of an
operation: the number and outcome of conditional branches, loop trip counts,
and memory addresses. It chooses public inputs (public keys, ciphertexts,
signatures, messages, lengths, context strings) and may repeat operations. It
does not learn secret keys, seeds, or internal coefficients except through the
operation's public output and error code.

Excluded from the model: power and electromagnetic analysis, fault injection,
cross-process cache timing, speculative execution, branch-predictor state, and
microarchitectural port contention. This is a scope statement, not a claim
that those attacks fail.

Secret classes:

- ML-KEM: decapsulation key (`s`, `z`, embedded public-key hash), the
  encapsulation message, and key-generation seeds `d` and `z`. The matrix
  `rho` derived from `d` is treated as public because the encapsulation key
  publishes it.
- ML-DSA: signing key (`rho`, `key`, `tr`, `s1`, `s2`, `t0`), signing
  randomness, and the key-generation seed `xi`.
- Shared primitives: hash, SHAKE, and HMAC inputs and their internal state.

Public classes: public keys, ciphertexts, signatures, packed lengths, context
strings, algorithm identifiers, error codes, and the ML-DSA hint and
challenge, which are published in the signature.

## Per-operation claims matrix

Evidence codes: **C** ctgrind scenario, **N** Callgrind Ir/Bc/Bi count
comparison, **K** Kani harness, **T** informational timing harness, **D**
manual disassembly review (recorded below when completed).

| Operation | Secret class | Claim | Evidence | Known exception or limit |
| --- | --- | --- | --- | --- |
| `pqcore-ct` masks, selects, equality | operands | Constant time by construction | K, C (`primitives`) | Software best effort; compiler may still transform |
| SHA-3, SHAKE, SHA-2, HMAC | message/key contents | Constant time in content at a fixed length | C (`sha3`, `shake`, `shake-incremental`, `sha512`, `hmac`, `hmac-sha512`), N | Length is public and changes padding/loop count |
| ML-KEM key generation | `z`, secret-key encoding | Constant time except standard rejection sampling driven by public `rho` | C (`mlkem-keygen-*`), N | `d`-derived `rho` is public; `SampleNTT` loop count is public |
| ML-KEM encapsulation | message, randomness | Constant time | C (`mlkem-encaps-512`) | Only ML-KEM-512 is exercised; the three sets share the engine |
| ML-KEM decapsulation, valid and invalid ciphertext | decapsulation key, ciphertext | Constant time, including implicit rejection | C (`mlkem-decaps-{512,768,1024}`, `mlkem-decaps-invalid-*`), N | N compares one valid and two corrupted ciphertexts |
| ML-KEM arithmetic kernels | coefficients | Constant time | C (`mlkem-kernel`), N | Bounded coefficient ranges are a documented precondition |
| ML-DSA key generation | `xi` | **Not constant time**: rejection sampling of secret `s1`/`s2` | N (recorded, counts vary), C only for a public-defined run (`mldsa-keygen-public`) | Timing reveals rejection counts, a FIPS 204 property; no ctgrind secret-taint claim |
| ML-DSA signing | signing key, `rnd`, message | **Not constant time**: rejection loop, samplers, hint encoding | N (recorded, counts vary), C covers the kernels below, not full signing | Timing reveals the number of rejected candidates and hint weight, as the standard allows |
| ML-DSA verification | none (public data) | Public-data operation; variable time permitted | C (`mldsa-verify-{44,65,87}`), N (recorded) | Handles only public keys, messages, signatures |
| ML-DSA NTT, rounding, packing kernels | coefficients | Constant time | C (`mldsa-ntt`, `mldsa-rounding`, `mldsa-packing`), N | Kernel-level only; not the full signing path |
| ML-DSA secret-key packing (`sk_encode`), signature packing (`sig_encode`, `w1_encode`) | secret coefficients | Constant time | C (`mldsa-keygen-pack`, `mldsa-sign-pack`, `mldsa-w1-encode`) | Hint encoding branches on published hint bits |
| ML-DSA secret-key decoding (`sk_decode`/`decode_eta`) | secret-key coefficients | Aggregate validity only | Source review | Not ctgrind-covered; the single final branch reveals key validity, not the failing index |
| ML-DSA masking sampler (`expand_mask`) | secret-derived XOF output | **Not constant time**: rejection sampling | C (`mldsa-expand-mask`, no branch on sampled values), N (recorded) | FIPS 204 Algorithm 28 rejection loop |
| ML-DSA verification hint path | none (public data) | Public-data operation | C (verify scenarios) | Branches on decoded hint/high bits |
| Generic `pqcore-math` modular helpers | operands | **Not approved for secret inputs** | Source review | No production caller; `mul_mod` division is variable-latency |
| ML-KEM validation and key/ciphertext import | none (public metadata) | Branches on lengths and encoding validity | C (`mlkem-public-validation`) | Error codes are public |
| ML-DSA validation and key/signature import | none (public metadata) | Branches on lengths and encoding validity | C (verify scenarios) | Error codes are public |

## Producing the disassembly

```bash
scripts/ct-disasm.sh
```

This builds the non-PIE release harness for x86_64 and the no_std cross corpus
in `verification/ct-cross` for aarch64, thumbv7em, and riscv32imac, then writes
demangled secret-path disassembly to one file per target under
`target/ct-disasm/`.

## What to look for

1. Conditional jumps (`j*`) whose flags come from secret-derived values.
   Public lengths, loop counters, and error paths on public data are fine.
2. Conditional moves (`cmov*`) are usually acceptable but can still leak on
   some microarchitectures; record them.
3. Secret-dependent memory operands (table lookup indexed by a secret).
4. Early returns in comparisons or validation of secret data.
5. Division or remainder instructions on secret operands (variable latency).
6. Compiler-introduced range checks on infallible conversions of secret
   values; those are why branch-free narrowing helpers are used.
7. Vector instructions whose lane count or shuffle pattern depends on a
   secret.

## Recording a review

For each reviewed symbol record: commit, symbol, reviewer, date, findings, and
whether a ctgrind scenario covers it. A review that finds nothing is still
recorded; an unrecorded review is treated as not done.

## Known limits

- Compiler codegen can change with any toolchain upgrade; reviews are only
  valid for the commit and toolchain recorded.
- Microarchitectural effects (caches, branch predictors, speculative
  execution) are not visible in static disassembly.
- No review has been completed or recorded yet for the current tree; a
  disassembly review is in progress.
