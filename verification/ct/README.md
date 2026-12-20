# Constant-time verification

First-class evidence for PQC-CT-001 and PQC-CT-005:

| Mechanism | Location | What it shows |
| --- | --- | --- |
| Valgrind ctgrind harness | `verification/ct/` | Secret inputs are marked undefined; Memcheck reports any branch or address that depends on them |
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

Scenarios (18): `primitives`, `hmac`, `hmac-sha512`, `sha3`, `sha512`,
`shake`, `shake-incremental`, `simd`, `mlkem-encaps-512`,
`mlkem-decaps-512`, `mlkem-decaps-invalid-512`, `mlkem-decaps-768`,
`mlkem-decaps-invalid-768`, `mlkem-decaps-1024`,
`mlkem-decaps-invalid-1024`, `mldsa-ntt`, `mldsa-rounding`, and
`mldsa-packing`, each in debug and release builds (36 Valgrind runs total).
ML-DSA signing and sampling loops are documented variable-time operations
and are not marked as secret inputs.

Run:

```bash
scripts/check-ctgrind.sh
```

The binary is built non-PIE so Valgrind can resolve Rust symbols. The harness
lives outside the workspace and is never linked into the module.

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
proof. No disassembly review gate has been completed, and side-channel
resistance in hardware is out of scope.
