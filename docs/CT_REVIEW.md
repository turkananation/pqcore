# Constant-time review checklist (PQC-CT-001, PQC-CT-005)

Status: **process checklist, not a proof.** Dynamic evidence lives in
`verification/ct/`; this document covers the manual review step that no tool
fully replaces.

## Evidence stack

| Layer | Tool | What it establishes |
| --- | --- | --- |
| Source rules | `pqcore-ct`, review | Branch-free masks/selects; no secret-dependent indices |
| Mask identities | Kani (`pqcore-ct/kani`) | Equality, less-than, select, and `eq_bytes` are correct for all inputs |
| Branch flow | ctgrind (`scripts/check-ctgrind.sh`) | No conditional jump or address depends on marked secret bytes in the exercised scenarios (18 scenarios x debug/release) |
| UB / provenance | Miri (`scripts/check-miri.sh`) | No undefined behavior in the documented subset |
| Timing | `verification/ct` timing binary | Informational Welch t statistic; noisy, never a proof |
| Codegen | This checklist | Human review of the emitted instructions for secret paths |

## Producing the disassembly

```bash
scripts/ct-disasm.sh
```

This builds the non-PIE release harness and writes demangled disassembly of
the secret-path symbols to `target/ct-disasm/secret-paths.txt`.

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
- No review has been completed yet for the current tree.
