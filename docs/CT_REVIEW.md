# Constant-time review checklist (PQC-CT-001, PQC-CT-005)

Status: **process checklist, not a proof.** Dynamic evidence lives in
`verification/ct/`; this document covers the manual review step that no tool
fully replaces.

## Evidence stack

| Layer | Tool | What it establishes |
| --- | --- | --- |
| Source rules | `pqcore-ct`, review | Branch-free masks/selects; no secret-dependent indices |
| Mask identities | Kani (`pqcore-ct/kani`) | Equality, less-than, select, and `eq_bytes` are correct for all inputs |
| Branch flow | ctgrind (`scripts/check-ctgrind.sh`) | No conditional jump or address depends on marked secret bytes in the exercised scenarios (45 scenarios x debug/release, 90 Valgrind runs) |
| Instruction/branch counts | `scripts/check-ct-counts.sh` | Callgrind with branch simulation: identical Ir/Bc/Bi across secret classes for 21 gated scenarios; 4 recorded but not gated (`mldsa-expand-mask`, `mldsa-keygen`, `mldsa-sign`, `mldsa-verify`). Dynamic evidence for exercised inputs, not a proof |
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
manual disassembly review (recorded below for commit `c91eeef`).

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
| FN-DSA NTT/FFT and fixed-point kernels | NTT coefficients, FFT values | Constant time at fixed public sizes | C (`fndsa-kernel`), N (`fndsa-simd-kernel`, gated), D | Kernel-level only; `fp_div`, the Gaussian sampler, and the LDL tree are excluded and variable-time |
| FN-DSA hash-to-point | message contents | Constant time in content at a fixed length | C (`fndsa-hash`), D | The rejection count depends on the public hash stream |
| FN-DSA `trim_i8`/`modq` codecs | secret-key coefficients | **Aggregate validity only**: range and canonicality checks branch | Source review; a `fndsa-codec` ctgrind run reports five contexts and is deliberately not gated | Reveals whether a coefficient is out of range, not which one; the `comp` format is variable-length by construction |
| FN-DSA signing | signing key, sampler output | **Not constant time**: Gaussian sampling, norm-rejection loop, padded retry | Source review; `verification/ct/VARIABLE-TIME.md` | No count gate; inherent to Falcon/FIPS 206 signing. The accepted signature distribution is independent of rejected candidates |
| FN-DSA key generation | secret seed | **Not constant time**: NTRU solve and key rejection | Source review; `verification/ct/VARIABLE-TIME.md` | No count gate; registry rows stay `draft` |
| LMS kernel | LM-OTS chain values, tree nodes | Constant time at fixed public sizes | C (`lms-kernel`), N (`lms-kernel`, gated), D | Kernel-level only; state and signing are outside the claim |
| XMSS kernel | WOTS+ chain values, tree nodes, seed | Constant time at fixed public sizes | C (`xmss-kernel`), N (`xmss-kernel`, gated), D | Kernel-level only; state and signing are outside the claim |
| LMS/XMSS verification | none (public data) | Public-data operation; variable time permitted | Source review; fuzz targets; interop harness | Handles only public keys, messages, signatures |
| LMS/XMSS key generation and signing | secret seeds, state | **Not constant time** and not claimed | Source review; `verification/ct/VARIABLE-TIME.md` | Non-approved development feature; SP 800-208 restricts these to hardware |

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

## Review record: 2026-12-21 (multi-target codegen review)

Status: **completed static review, not a proof.** This records one manual
review pass of the emitted instructions for the secret paths. It does not
establish constant time for all inputs, compilers, or targets.

| Field | Value |
| --- | --- |
| Reviewed commit | `c91eeef` (current HEAD) |
| Reviewer | SubQ Savant 1.4 Free (AI agent), requested and supervised by the repository owner |
| Date | 2026-12-21 |
| Rust toolchain | rustc 1.100.0 (0ef1bc386 2026-11-09) |
| Disassemblers | GNU objdump 2.42 (x86_64); Ubuntu LLVM 18.1.3 `llvm-objdump` (cross targets) |
| Command | `scripts/ct-disasm.sh` |

Targets reviewed (artifacts under `target/ct-disasm/`):

| Target | Material | Functions | Lines |
| --- | --- | --- | --- |
| x86_64-unknown-linux-gnu | full ct harness binary plus host cross corpus | 2,422 | 407,479 |
| aarch64-unknown-linux-gnu | no_std cross corpus | 1,111 | 157,479 |
| thumbv7em-none-eabihf | no_std cross corpus | 1,098 | 205,216 |
| riscv32imac-unknown-none-elf | no_std cross corpus | 1,097 | 216,427 |

The cross corpus (`verification/ct-cross`) instantiates ML-KEM-512,
ML-DSA-44, the scalar and SIMD kernels, SHA-3/SHAKE/HMAC, the secret
container, and the SLH-DSA, HQC, FN-DSA, LMS, XMSS, and Keccak lane/kernel
backends. The x86_64 material is the full harness binary (every parameter set)
plus the same host cross corpus, because the harness does not link every
algorithm crate.

Screen totals (hits attributed to functions): x86_64 130 division/remainder,
3,151 conditional moves, 414 indirect calls/jumps; aarch64 34 divisions, 2,681
conditional selects, 231 sign/bit test-and-branches, 2 indirect calls;
thumbv7em 23 divisions, 6,623 IT-predicated instructions; riscv32imac 27
divisions. Each division was attributed to a length or public-parameter
computation; each indirect transfer to `memcpy`/`memset` or fixed trait
dispatch; the remaining bit-test branches to public bounds or documented
variable-time paths.

### Method

1. Generated per-target demangled disassembly for the secret-path crates
   (`pqcore-ct`, `pqcore-math`, `pqcore-hash`, `pqcore-secret`, `pqcore-mlkem`,
   `pqcore-mldsa`, `pqcore-slhdsa`, `pqcore-hqc`, `pqcore-fndsa`,
   `pqcore-lms`, `pqcore-xmss`, and the ML-KEM, ML-DSA, SLH-DSA, HQC, FN-DSA,
   LMS, XMSS, and Keccak lane/kernel backends).
2. Screened every target for integer division and remainder instructions,
   conditional moves/predication, indirect branches, and sign-bit test-and-
   branch lowering (`tbnz`/`tbz`).
3. Attributed each hit to its enclosing function and inspected the operands
   and surrounding instructions by hand, using object relocations to resolve
   calls in unlinked rlib material.
4. Classified every remaining conditional branch by the values it compares
   (loop counters, lengths, and public parameters versus coefficient or
   sampler values), focusing on the newer crates.
5. Cross-checked the conclusions against the ctgrind scenarios and Callgrind
   count comparisons, and fixed the one codegen finding that contradicted a
   source-level branchless claim.

### Findings

| # | Target | Finding | Disposition |
| --- | --- | --- | --- |
| 1 | aarch64 | LLVM unrolled the branchless mask select in HQC `gf256::mul` and reconstituted a `tbnz`/`tbz` bit-test chain on the secret operand inside `pqcore_hqc::code::rs::{correct_errors,error_locator}`. Source was branchless; codegen was not. The RS decoder is not covered by the HQC ctgrind scenarios. | **Fixed.** The mask now passes through `pqcore_ct::optimization_barrier`. Re-disassembly shows no `tbnz`/`tbz` in `correct_errors` or `gf256::mul`, and only one public length check in `error_locator`. `cargo test -p pqcore-hqc` passes. |
| 2 | aarch64 | Sign-bit `tbnz`/`tbz` in FN-DSA fixed-point code: `fp_inv`, `Real::{rdiv,scaled_integer}`, `fft::poly_ldl_fft`, `keygen::{solve_ntru,solve_ntru_intermediate,solve_ntru_binary_depth0,make_fg}`, `bigint::zint_rebuild_crt`, plus codec validity checks. | Accepted: every hit is in signing's Gaussian sampler/LDL tree or key generation (both documented variable-time), or in a codec validity check. The FN-DSA NTT/FFT kernel paths themselves contain only branchless `csel`/`cmov` selects; `fndsa-kernel` passes ctgrind. |
| 3 | all | Integer divisions and remainders in the newer crates (LMS, XMSS, HQC, SLH-DSA, Keccak, FN-DSA) divide lengths or public parameters: `count_of(n, len)`, `position % 255`, HQC rotate by `n`, WOTS checksum by `w`, SLH-DSA `Hashes::t`. ML-KEM's `chunks_exact_mut` divisions are unchanged. | Accepted: no secret operand. Recorded in VARIABLE-TIME.md where the operation is reachable from a secret path. |
| 4 | aarch64 | Bit-test branches in SLH-DSA `fors::node_inner`, `xmss::node_inner`, and `wots::chain` test public tree heights, indices, and chain positions; HQC `rs::error_locator` keeps one `tbnz` on the sign bit of a public length argument. | Accepted: public parameters and lengths. |
| 5 | all | Conditional subtraction and selects appear as `cmov` (x86_64), `csel` (aarch64), IT-predicated instructions (thumbv7em), or mask arithmetic (riscv32imac). FN-DSA fixed-point selects are the bulk of the new `cmov`/`csel` material. | Accepted: all are branchless selects. `cmov`/`csel` can still leak on some microarchitectures, which is why they are recorded rather than treated as proof. |
| 6 | x86_64 | Indirect calls in the filtered set are PLT/GOT calls to `memcpy`/`memset` and trait-object dispatch through fixed kernel/accelerator pointers (`call *%r12` in the HQC hardware adapter, `call *%rbp` in HQC multiply). There are no indirect jumps or jump tables. | Accepted: no secret-indexed transfer. |
| 7 | all | No table load indexed by a secret coefficient was found in the filtered set. NTT zeta tables advance by loop counter; Keccak indices are fixed; LMS/XMSS address words are derived from public indices; FORS and sampler tables are in paths already documented variable-time. | Accepted, bounded by the reviewed targets. |
| 8 | all | Intentional variable-time paths remain: ML-DSA keygen/signing rejection loops and samplers, ML-KEM `sample_ntt` on public `rho`, HQC `SampleSupport1`, and the FN-DSA sampler, rejection loop, padded retry, and key generation. Callgrind counts vary across inputs for the recorded ML-DSA scenarios. | Documented in VARIABLE-TIME.md and the claims matrix. |
| 9 | all | Aggregate validity branches remain in ML-DSA `decode_eta`, the FN-DSA `trim_i8`/`modq` codecs, and LMS/XMSS state-record decoding. | Documented; not ctgrind-gated. A `fndsa-codec` ctgrind run reports five contexts, which is recorded rather than hidden. |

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
| FN-DSA NTT/FFT kernel and hash-to-point | `fndsa-kernel`, `fndsa-hash` |
| LMS/XMSS kernels and lane backends | `lms-kernel`, `lms-simd-kernel`, `xmss-kernel`, `xmss-simd-kernel` |
| Keccak lane kernel | `keccak-simd` |

Not covered: full secret-tainted ML-DSA keygen and signing (intentional
rejection sampling makes them fail ctgrind by design), `sk_decode`, the
aggregate `decode_eta` validity branch, FN-DSA codecs/signing/keygen, and
LMS/XMSS state handling and signing.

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
- The multi-target review recorded above covers commit `c91eeef` with rustc
  1.100.0 only; compiler codegen changes with any toolchain upgrade, so the
  review must be repeated for a new toolchain. It is a static review, not a
  proof.
