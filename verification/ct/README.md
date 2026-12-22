# Constant-time verification

First-class evidence for PQC-CT-001 and PQC-CT-005:

| Mechanism | Location | What it shows |
| --- | --- | --- |
| Valgrind ctgrind harness | `verification/ct/` | Secret inputs are marked undefined; Memcheck reports any branch or address that depends on them |
| Instruction/branch counts | `scripts/check-ct-counts.sh` | Callgrind with branch simulation: identical Ir/Bc/Bi across secret classes for the gated scenarios; dynamic evidence for exercised inputs, not a proof |
| Kani mask/select proofs | `crates/core/pqcore-ct/kani/proofs.rs` | Equality, less-than, select, and boolean-mask identities for all inputs |
| Miri | `scripts/check-miri.sh` | Undefined behavior and provenance checks over the documented test subset |
| Variable-time inventory | `VARIABLE-TIME.md` | Every intentional variable-time operation with justification |
| Secret types | `pqcore-secret` | No `Eq`, `Ord`, `Index`, `Copy`, or content-revealing `Debug` |
| Branchless primitives | `pqcore-ct` | Masks and selects with optimization barriers |

## ctgrind harness

The harness marks secret inputs (message, ML-KEM secret-key components,
HMAC key, hash input) as undefined through a tiny C shim that issues
`VALGRIND_MAKE_MEM_UNDEFINED`. Under `valgrind --tool=memcheck`, any
conditional jump or memory address derived from those bytes is an error.

Scenarios (45): `primitives`, `hmac`, `hmac-sha512`, `sha3`, `sha512`,
`shake`, `shake-incremental`, `simd`, and `keccak-simd`; ML-KEM key generation
for 512/768/1024, encapsulation, decapsulation for 512/768/1024 with valid and
invalid ciphertexts, the kernel, public-key validation, and the hardware
adapter; ML-DSA NTT, SIMD kernel, hardware adapter over the software
accelerator, rounding, packing, keygen/sign packing, `w1` encoding, mask
expansion, public keygen, and verification for 44/65/87; the SLH-DSA kernel;
the HQC portable kernel, lane kernel, and hardware adapter; the FN-DSA kernel
and hash-to-point; and the LMS and XMSS kernels, portable and lane backends,
each in debug and release builds (90 Valgrind runs total).
ML-DSA signing and sampling loops, the HQC fixed-weight sampler, and FN-DSA
signing, key generation, and codecs are documented variable-time or
aggregate-validity operations and are not marked as gated secret inputs.

Run:

```bash
scripts/check-ctgrind.sh
```

The binary is built non-PIE so Valgrind can resolve Rust symbols. The harness
lives outside the workspace and is never linked into the module.

## Instruction/branch counts

`scripts/check-ct-counts.sh` runs `verification/ct/src/bin/counts.rs` under
Valgrind Callgrind with `--branch-sim=yes` and a collection toggle around the
measured operation, so setup and teardown are excluded. It compares instruction
(`Ir`), conditional-branch (`Bc`), and indirect-branch (`Bi`) counts across
secret classes for 21 gated scenarios: `sha3`, `hmac`, `shake`, `mlkem-ntt`,
`mlkem-cbd`, `mlkem-keygen`, `mlkem-decaps`, `mldsa-ntt`, `mldsa-rounding`,
`mldsa-packing`, `mlkem-simd-ntt`, `mldsa-simd-kernel`, `slhdsa-simd-kernel`,
`mlkem-hw-kernel`, `hqc-kernel`, `hqc-simd-kernel`, `fndsa-simd-kernel`,
`lms-kernel`, `lms-simd-kernel`, `xmss-kernel`, and `xmss-simd-kernel`. Four
scenarios are recorded but not gated
because their variability is intentional or their inputs are public:
`mldsa-expand-mask`, `mldsa-keygen`, `mldsa-sign`, and `mldsa-verify`.

This is dynamic evidence for the exercised inputs, not a proof: equal counts
do not rule out a data-dependent branch that happens to take the same path for
the sampled values, and Callgrind does not model microarchitectural effects.

## Miri

```bash
scripts/check-miri.sh
```

Requires the pinned nightly toolchain with the `miri` and `rust-src`
components. The script covers constant-time helpers, secret containers, types,
DRBG, registry, hash, selected math kernel tests, entropy health/adapters,
ML-KEM container/validation tests, ML-DSA rounding/sampling/packing and
metadata tests, and module lifecycle. The 3000-vector ML-KEM corpus, the
full ML-DSA ACVP/Wycheproof corpora, signature rejection loops, and the
16-million-value Barrett sweep are intentionally excluded.

## Limitations

Software constant time is best effort across compilers and targets. ctgrind
checks one execution path per scenario on x86_64 under Valgrind's
instrumentation; it is not a proof for every input, every compiler, or every
target. Miri checks UB but does not model timing. The timing binary reports
informational Welch t statistics and is noisy; it is not a constant-time
proof. The Callgrind count comparison is likewise dynamic evidence for the
exercised inputs only. The multi-target disassembly review is recorded in
`docs/CT_REVIEW.md` for commit `c91eeef`; it is static evidence, not a gate or
a proof. Side-channel resistance in hardware is out of scope.
