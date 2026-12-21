# Constant-time review checklist (PQC-CT-001, PQC-CT-005)

Status: **process checklist, not a proof.** Dynamic evidence lives in
`verification/ct/`; this document covers the manual review step that no tool
fully replaces.

## Evidence stack

| Layer | Tool | What it establishes |
| --- | --- | --- |
| Source rules | `pqcore-ct`, review | Branch-free masks/selects; no secret-dependent indices |
| Mask identities | Kani (`pqcore-ct/kani`) | Equality, less-than, select, and `eq_bytes` are correct for all inputs |
| Branch flow | ctgrind (`scripts/check-ctgrind.sh`) | No conditional jump or address depends on marked secret bytes in the exercised scenarios (38 scenarios x debug/release, 76 Valgrind runs) |
| Instruction/branch counts | `scripts/check-ct-counts.sh` | Callgrind with branch simulation: identical Ir/Bc/Bi across secret classes for 16 gated scenarios; 4 recorded but not gated (`mldsa-expand-mask`, `mldsa-keygen`, `mldsa-sign`, `mldsa-verify`). Dynamic evidence for exercised inputs, not a proof |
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
manual disassembly review (recorded below for commit `9c24c30`).

| Operation | Secret class | Claim | Evidence | Known exception or limit |
| --- | --- | --- | --- | --- |
| `pqcore-ct` masks, selects, equality | operands | Constant time by construction | K, C (`primitives`) | Software best effort; compiler may still transform |
| SHA-3, SHAKE, SHA-2, HMAC | message/key contents | Constant time in content at a fixed length | C (`sha3`, `shake`, `shake-incremental`, `sha512`, `hmac`, `hmac-sha512`), N | Length is public and changes padding/loop count |
| ML-KEM key generation | `z`, secret-key encoding | Constant time except standard rejection sampling driven by public `rho` | C (`mlkem-keygen-*`), N | `d`-derived `rho` is public; `SampleNTT` loop count is public |
| ML-KEM encapsulation | message, randomness | Constant time | C (`mlkem-encaps-512`) | Only ML-KEM-512 is exercised; the three sets share the engine |
| ML-KEM decapsulation, valid and invalid ciphertext | decapsulation key, ciphertext | Constant time, including implicit rejection | C (`mlkem-decaps-{512,768,1024}`, `mlkem-decaps-invalid-*`), N | N compares one valid and two corrupted ciphertexts |
| ML-KEM arithmetic kernels | coefficients | Constant time | C (`mlkem-kernel`), N (`mlkem-ntt`, `mlkem-simd-ntt`) | Bounded coefficient ranges are a documented precondition |
| ML-KEM SIMD kernel | coefficients | Constant time | C (`simd`), N (`mlkem-simd-ntt`) | Safe lane-structured Rust; no intrinsics and no speedup claim |
| ML-KEM hardware-adapter kernel | coefficients | Constant time | C (`mlkem-hw-software`), N (`mlkem-hw-kernel`) | Kernel-level only; the hardware adapter runs the software reference accelerator, not real hardware |
| SLH-DSA WOTS+/tree kernels | chain inputs, secret seed | Constant time at fixed public lengths | C (`slhdsa-kernel`), N (`slhdsa-simd-kernel`) | Kernel-level only; full SLH-DSA signing has its own paths |
| HQC arithmetic kernels | vectors, field elements | Constant time for the kernel operations | C (`hqc-kernel`, `hqc-simd`, `hqc-hw-software`), N (`hqc-kernel`, `hqc-simd-kernel`) | `SampleSupport1` fixed-weight rejection sampling is intentionally variable-time and is not a kernel operation |
| ML-DSA key generation | `xi` | **Not constant time**: rejection sampling of secret `s1`/`s2` | N (recorded, counts vary), C only for a public-defined run (`mldsa-keygen-public`) | Timing reveals rejection counts, a FIPS 204 property; no ctgrind secret-taint claim |
| ML-DSA signing | signing key, `rnd`, message | **Not constant time**: rejection loop, samplers, hint encoding | N (recorded, counts vary), C covers the kernels below, not full signing | Timing reveals the number of rejected candidates and hint weight, as the standard allows |
| ML-DSA verification | none (public data) | Public-data operation; variable time permitted | C (`mldsa-verify-{44,65,87}`), N (recorded) | Handles only public keys, messages, signatures |
| ML-DSA NTT, rounding, packing kernels | coefficients | Constant time | C (`mldsa-ntt`, `mldsa-rounding`, `mldsa-packing`), N | Kernel-level only; not the full signing path |
| ML-DSA SIMD and hardware-adapter kernels | coefficients | Constant time | C (`mldsa-simd`, `mldsa-hw-software`), N (`mldsa-simd-kernel`) | Kernel-level only; the hardware adapter runs the software reference accelerator, not real hardware |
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

## Review record: 2026-12-20 (multi-target codegen review)

Status: **completed static review, not a proof.** This records one manual
review pass of the emitted instructions for the secret paths. It does not
establish constant time for all inputs, compilers, or targets.

| Field | Value |
| --- | --- |
| Reviewed commit | `9c24c30` (tree with the multi-target `ct-disasm.sh`; parent `3d6bc12`) |
| Reviewer | SubQ Savant 1.4 Free (AI agent), requested and supervised by the repository owner |
| Date | 2026-12-20 |
| Rust toolchain | rustc 1.100.0 (0ef1bc386 2026-11-09) |
| Disassemblers | GNU objdump 2.42 (x86_64); Ubuntu LLVM 18.1.3 `llvm-objdump` (cross targets) |
| Command | `scripts/ct-disasm.sh` |

Targets reviewed (artifacts under `target/ct-disasm/`):

| Target | Material | Functions | Lines |
| --- | --- | --- | --- |
| x86_64-unknown-linux-gnu | full ct harness binary | 128 | 49,257 |
| aarch64-unknown-linux-gnu | no_std cross corpus | 268 | 56,183 |
| thumbv7em-none-eabihf | no_std cross corpus | 256 | 68,949 |
| riscv32imac-unknown-none-elf | no_std cross corpus | 256 | 53,668 |

The cross corpus (`verification/ct-cross`) instantiates ML-KEM-512,
ML-DSA-44, the scalar and SIMD kernels, SHA-3/SHAKE/HMAC, and the secret
container. The x86_64 binary covers every parameter set.

### Method

1. Generated per-target demangled disassembly for the secret-path crates
   (`pqcore-ct`, `pqcore-math`, `pqcore-mlkem`, `pqcore-mldsa`, `pqcore-hash`,
   `pqcore-secret`, `pqcore-mlkem-simd`).
2. Screened every target for integer division and remainder instructions,
   conditional moves/predication, indirect branches, and sign-bit test-and-
   branch lowering (`tbnz`/`tbz`).
3. Attributed each hit to its enclosing function and inspected the operands
   and surrounding instructions by hand.
4. Extracted the NTT kernels per target and classified every conditional
   branch by the values it compares (loop counters and lengths versus
   coefficient values).
5. Cross-checked the conclusions against the ctgrind scenarios and Callgrind
   count comparisons.

### Findings

| # | Target | Finding | Disposition |
| --- | --- | --- | --- |
| 1 | aarch64 | LLVM lowered the branchless masked add in `caddq`/`csubq` to `tbnz`/`tbz` branches on the sign bit of secret ML-DSA coefficients inside `pqcore_mldsa::ntt::{ntt,inv_ntt,pointwise_mul}`. Source was branchless; codegen was not. | **Fixed.** The mask now passes through `pqcore_ct::optimization_barrier`. Re-disassembly shows `asr`/`and`/`add` sequences and no sign-bit branches in those functions. |
| 2 | x86_64 | `u16::try_from` range-check branches on secret values in ML-KEM `compress_bounded`/`decompress_bounded` (caught by ctgrind `mlkem-kernel`) and in `add_message`. | **Fixed.** Replaced with infallible branchless narrowing; `mlkem-kernel` now passes ctgrind. |
| 3 | all | Integer divisions in ML-KEM `encrypt_body`/`decaps` come from `slice::chunks_exact_mut` length computation (slice length divided by public chunk size). Divisions in generic `pqcore-math` come from public moduli/exponents. | Accepted: no secret operand. Recorded in VARIABLE-TIME.md. |
| 4 | all | Conditional subtraction appears as `cmov` (x86_64), `csel` (aarch64), predicated `addmi` (thumbv7em), or `srai`/`and`/`add` (riscv32imac). | Accepted: all are branchless selects. |
| 5 | x86_64 | Indirect calls in the filtered set are PLT/GOT calls to `memcpy`/`memset`; there are no indirect jumps or jump tables. | Accepted: no secret-dependent transfer. |
| 6 | all | NTT branch conditions compare loop counters and slice lengths, not coefficients, after finding 1 was fixed. | Accepted. |
| 7 | all | No table load indexed by a secret coefficient was found. NTT zeta tables advance by loop counter; Keccak indices are fixed; FORS/`sample_in_ball` indices come from public values or sequential XOF output. | Accepted, bounded by the reviewed targets. |
| 8 | all | Intentional variable-time paths remain: ML-DSA keygen/signing rejection loops and samplers, ML-KEM `sample_ntt` on public `rho`. Callgrind counts vary across inputs for the recorded ML-DSA scenarios. | Documented in VARIABLE-TIME.md and the claims matrix. |
| 9 | all | One aggregate validity branch remains in ML-DSA `decode_eta` after the per-index early return was removed. | Documented; not ctgrind-covered. |

### ctgrind coverage of the reviewed code

| Reviewed area | ctgrind scenario |
| --- | --- |
| `pqcore-ct` helpers | `primitives` |
| Keccak/SHAKE | `sha3`, `shake`, `shake-incremental` |
| SHA-512/HMAC | `sha512`, `hmac`, `hmac-sha512` |
| ML-KEM keygen/encaps/decaps | `mlkem-keygen-*`, `mlkem-encaps-512`, `mlkem-decaps-*`, `mlkem-decaps-invalid-*` |
| ML-KEM kernels/validation | `mlkem-kernel`, `mlkem-public-validation` |
| SIMD kernel | `simd` |
| ML-DSA NTT/rounding/packing | `mldsa-ntt`, `mldsa-rounding`, `mldsa-packing` |
| ML-DSA SIMD and hardware-adapter kernels | `mldsa-simd`, `mldsa-hw-software` |
| ML-DSA key/signature packing | `mldsa-keygen-pack`, `mldsa-sign-pack`, `mldsa-w1-encode` |
| ML-DSA masking sampler | `mldsa-expand-mask` (intentional rejection loop) |
| ML-DSA keygen/verify | `mldsa-keygen-public` (no secret taint), `mldsa-verify-{44,65,87}` |
| ML-KEM hardware adapter | `mlkem-hw-software` |
| SLH-DSA kernel | `slhdsa-kernel` |
| HQC kernels and hardware adapter | `hqc-kernel`, `hqc-simd`, `hqc-hw-software` |

Not covered: full secret-tainted ML-DSA keygen and signing (intentional
rejection sampling makes them fail ctgrind by design), `sk_decode`, and the
aggregate `decode_eta` validity branch.

### Limits of this record

- This is an AI-assisted static review of one commit and one toolchain, not a
  human sign-off and not a formal proof.
- Compiler codegen changes with any toolchain upgrade; the record is valid
  only for the commit and toolchain above.
- Callgrind, ctgrind, and disassembly are dynamic or static evidence for the
  exercised inputs and reviewed symbols; they cannot rule out
  microarchitectural leakage (caches, branch predictors, speculation, power,
  EM).
- The cross-target material is a representative no_std corpus, not the full
  parameter-set matrix; the x86_64 binary is the full harness.

## Review addendum: 2026-12-21 (HQC constant-time findings)

Adding HQC to the ctgrind harness (`hqc-kernel`, `hqc-simd`, `hqc-hw-software`)
found secret-dependent conditional branches on values derived from marked
secret vectors. Memcheck reported them through Valgrind's `u8::try_from`
range check in `pqcore_hqc::kernel::from_words` and
`pqcore_hqc_simd::mul::from_words`, in the GF(2^8) byte conversions of
`pqcore_hqc_simd::gf`, in the word packing of `pqcore_hw_backend::hqc`, and in
the bit-test-then-set loop of both `rotate` implementations.

Disposition: **fixed** in this pass. The narrowing conversions now use
infallible branchless byte extraction, the rotate loop ORs the 0/1 bit
unconditionally into a zeroed output, and the hardware adapter decomposes words
through native-endian bytes. Re-running the three HQC scenarios under
Memcheck in debug and release reports 0 errors, and the HQC Callgrind
scenarios have identical Ir/Bc/Bi across secret classes. This remains dynamic
evidence, not a proof.

## Known limits

- Compiler codegen can change with any toolchain upgrade; reviews are only
  valid for the commit and toolchain recorded.
- Microarchitectural effects (caches, branch predictors, speculative
  execution) are not visible in static disassembly.
- The multi-target review recorded below covers commit `9c24c30` with rustc
  1.100.0 only; compiler codegen changes with any toolchain upgrade, so the
  review must be repeated for a new toolchain. It is a static review, not a
  proof.
