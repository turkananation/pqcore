# Keccak and SP 800-185 Benchmarks

Status: **measured on one host, not a performance or side-channel claim.**

This document records reproducible measurements of the scalar Keccak-f\[1600\]
permutation, the lane-structured multi-buffer Keccak backend
(`pqcore-keccak-simd`), and the SP 800-185 constructions in `pqcore-hash`
(cSHAKE, KMAC, TupleHash, ParallelHash). ParallelHash hashes inner blocks in
groups of four through `permute_x4`, so the document compares the serial
inner-sponge path with the batched path.

Two kinds of numbers are recorded:

- **Callgrind instruction/branch counts** are deterministic for a fixed
  binary, input, and toolchain. The collection window is toggled around the
  measured case function by Callgrind, so case setup and process startup are
  excluded.
- **Wall-clock medians** are noisy, especially on shared or virtualized hosts.
  The reported interval is a distribution-free order-statistic 95% interval for
  the median. Wall-clock numbers are informational and are never gated in CI.

Neither kind of measurement is a constant-time proof: equal or lower counts do
not rule out data-dependent behavior that happens to take the same path for the
sampled values, and Callgrind does not model caches, branch predictors,
speculation, power, or EM. See `docs/CT_REVIEW.md` and
`verification/ct/VARIABLE-TIME.md`.

## Environment

| Field | Value |
| --- | --- |
| Host | linux x86_64 |
| CPU | Intel(R) Core(TM) i3-5005U CPU @ 2.00GHz |
| Toolchain | rustc 1.100.0 (0ef1bc386 2026-11-09) |
| Valgrind | 3.22.0 (Callgrind) |
| Date | 2026-12-20 (UTC) |

The host is a shared development machine, so absolute wall-clock values are
not comparable across runs; the deterministic instruction counts are.

## Exact commands

From the repository root:

```bash
# Wall-clock timings (release build, warmup + 25 sampled batches).
cargo run --release -p pqcore-keccak-simd --features bench --bin keccak_bench -- wall

# Deterministic Callgrind instruction/branch counts.
CARGO_PROFILE_RELEASE_DEBUG=false \
  cargo run --release -p pqcore-keccak-simd --features bench --bin keccak_bench -- callgrind

# Per-state regression gate: fails when x4 is not strictly cheaper than scalar.
CARGO_PROFILE_RELEASE_DEBUG=false \
  cargo run --release -p pqcore-keccak-simd --features bench --bin keccak_bench -- gate

# Optional substring filter, for example only the permutation cases.
CARGO_PROFILE_RELEASE_DEBUG=false \
  cargo run --release -p pqcore-keccak-simd --features bench --bin keccak_bench -- callgrind keccak-permute
```

`CARGO_PROFILE_RELEASE_DEBUG=false` only strips debug metadata: Callgrind 3.22
cannot resolve symbols in a binary carrying this toolchain's debug information
(it reports `Can't make sense of .rodata section mapping` and attributes all
main-executable work to unnamed objects). Code generation is unchanged (same
release profile: `opt-level = 3`, `codegen-units = 1`, fat LTO,
`overflow-checks = true`).

The harness is `crates/simd/pqcore-keccak-simd/src/bin/keccak_bench.rs`. Each
case is an `#[inline(never)]` function, invoked a fixed number of times per
sample, and returns a checksum so the optimizer cannot delete the work.
Callgrind runs use `--collect-atstart=no --toggle-collect=*<case function>*`
with `--branch-sim=yes`.

| case | repetitions per sample | operations per repetition |
| --- | ---: | ---: |
| `keccak-permute-scalar` | 1000 | 1 state |
| `keccak-permute-x2` | 1000 | 2 states |
| `keccak-permute-x4` | 1000 | 4 states |
| `cshake128-1024`, `cshake256-1024` | 200 | 1 hash of 1024 bytes |
| `kmac128-1024`, `kmac256-1024` | 200 | 1 tag of 1024 bytes, 32-byte key |
| `tuplehash128-8x128`, `tuplehash256-8x128` | 200 | 1 digest of 8 × 128-byte elements |
| `parallelhash128-1024x64`, `parallelhash256-1024x64` | 100 | 1 digest of 1024 bytes in 16 × 64-byte blocks, portable kernel |
| `parallelhash128-x4-1024x64`, `parallelhash256-x4-1024x64` | 100 | the same digest with `SimdKeccakKernel` driving the batched inner states |

## Deterministic instruction counts (Callgrind)

`Ir` is instructions, `Bc` conditional branches, `Bi` indirect branches for the
whole measured region; `Ir/op` divides by repetitions and by the operations per
repetition (states for Keccak, one hash otherwise).

| case | Ir | Bc | Bi | Ir/op |
| --- | ---: | ---: | ---: | ---: |
| `keccak-permute-scalar` | 7079067 | 25001 | 0 | 7079 |
| `keccak-permute-x2` | 13604110 | 30001 | 1000 | 6802 |
| `keccak-permute-x4` | 28249126 | 30001 | 1000 | 7062 |
| `cshake128-1024` | 19235107 | 2232413 | 1201 | 96175 |
| `cshake256-1024` | 20593707 | 2218013 | 1201 | 102968 |
| `kmac128-1024` | 21821709 | 2550813 | 2001 | 109108 |
| `kmac256-1024` | 22975509 | 2478813 | 2001 | 114877 |
| `tuplehash128-8x128` | 19634833 | 2282001 | 1400 | 98174 |
| `tuplehash256-8x128` | 21000433 | 2267601 | 1400 | 105002 |
| `parallelhash128-1024x64` | 21101003 | 1568112 | 3501 | 211010 |
| `parallelhash256-1024x64` | 26447013 | 2182613 | 3501 | 264470 |
| `parallelhash128-x4-1024x64` | 20723612 | 1538713 | 3601 | 207236 |
| `parallelhash256-x4-1024x64` | 26071312 | 2153013 | 3601 | 260713 |

### Per-state ratios

| case | Ir/state | ratio vs scalar |
| --- | ---: | ---: |
| scalar permutation | 7079 | 1.000x |
| x2 lane group | 6802 | 1.041x |
| x4 lane group | 7062 | 1.002x |

The regression gate (`keccak_bench gate`) enforces only that x4 is strictly
below scalar and prints the ratio. The 1.5x target is **not** met: the best
measured ratio is 1.041x for x2 and 1.002x for x4.

This is nevertheless a large improvement over the previous x4 kernel, which
cost 12,963 Ir/state: the lane-major round with fixed lane indices is 1.84x
cheaper per state than the earlier loop-and-`Option` formulation.

## Phase profile of the x4 round

To attribute instructions by phase, the round helpers were temporarily marked
`#[inline(never)]` and the x4 case was profiled with Callgrind function
attribution (`--toggle-collect=*case_keccak_x4*`). The instrumented build costs
47.3M Ir per 1000 x4 calls; the final fully inlined build costs 28.2M, so
absolute values are inflated by call overhead. Proportions are still
informative:

| phase | Ir/round (x4 call) | share |
| --- | ---: | ---: |
| theta | 701 | 38.6% |
| rho/pi | 293 | 16.1% |
| chi | 789 | 43.4% |
| iota | 10 | 0.6% |
| transpose in/out, zeroize, loop overhead | 25 | 1.4% |

Per state and round that is roughly 175 (theta), 73 (rho/pi), 197 (chi), 3
(iota). Chi and theta dominate: they are the lane-wise Boolean layers, and each
`[u64; 4]` lane operation currently lowers to four scalar 64-bit operations.

### Why the 1.5x target was not reached

The round is written over `[[u64; W]; 25]` with constant lane indices, no
bounds checks, no `Option`, and no scratch zeroization inside the loop. The
remaining barrier is LLVM's straight-line (SLP) vectorizer on this toolchain:
standalone `[u64; 4]` XOR helpers do compile to `xorps`, but once a full phase
is inlined the same helpers remain scalar. Loop vectorization does fire for
dynamically-sized slice loops, but Keccak's lane-specific rotations and
permutation are not expressible as one uniform loop. Splitting phases into
`#[inline(never)]` functions was measured at 11,838 Ir/state, worse than the
inlined 7,062, so it was reverted. Without architecture intrinsics or
`core::simd` (still unstable on this toolchain), no formulation tested produced
a vectorized full round.

## ParallelHash before/after batching

The serial version hashed every inner block through its own scalar sponge. The
batched version absorbs four blocks into four inner states and advances them
with `permute_x4` per rate chunk; three blocks use x4 with a dummy state, two
use x2, and one uses the scalar sponge.

| case | Ir/op before (serial inner sponge) | Ir/op after (portable kernel) | Ir/op after (x4 SIMD kernel) |
| --- | ---: | ---: | ---: |
| `parallelhash128-1024x64` | 223605 | 211010 | 207236 |
| `parallelhash256-1024x64` | 280881 | 264470 | 260713 |

Batching with the portable kernel lowers instructions by 5.6% (128) and 5.9%
(256) because the inner digest is computed directly on sponge states instead
of through four separate sponge byte loops. The x4 kernel adds a further 1.8%
(128) and 1.4% (256) over the portable kernel. No speedup is claimed beyond
these counts.

## Wall-clock timings

Release build, three warmup batches, 25 sampled batches, median of
per-operation times with the 95% order-statistic interval. Treat every value as
noisy. Measured 2026-12-20T12:20Z on the host above. For the x2/x4 permutation
cases the value is per state.

| case | median ns/op | 95% interval ns/op | samples |
| --- | ---: | ---: | ---: |
| `keccak-permute-scalar` | 2042.8 | 1943.0 - 8005.8 | 25 |
| `keccak-permute-x2` | 2327.5 | 2130.6 - 4569.8 | 25 |
| `keccak-permute-x4` | 2391.2 | 2314.9 - 2948.1 | 25 |
| `cshake128-1024` | 25644.0 | 23686.6 - 33408.8 | 25 |
| `cshake256-1024` | 27601.7 | 25447.7 - 36123.2 | 25 |
| `kmac128-1024` | 30089.3 | 27272.6 - 38436.7 | 25 |
| `kmac256-1024` | 31677.0 | 29081.6 - 32238.1 | 25 |
| `tuplehash128-8x128` | 26831.6 | 24571.4 - 27438.2 | 25 |
| `tuplehash256-8x128` | 28853.0 | 26276.4 - 29438.7 | 25 |
| `parallelhash128-1024x64` | 63256.6 | 60370.4 - 72605.0 | 25 |
| `parallelhash256-1024x64` | 77740.5 | 73850.8 - 79364.4 | 25 |
| `parallelhash128-x4-1024x64` | 68700.6 | 66083.0 - 73075.5 | 25 |
| `parallelhash256-x4-1024x64` | 84070.9 | 79015.1 - 87450.2 | 25 |

Per-state wall-clock medians for x2/x4 (2,327 / 2,391 ns) are not below the
scalar median (2,043 ns), matching the instruction counts; the ParallelHash x4
cases are about 8-9% slower than the portable batched path. Repeat runs on this
host vary by up to about 2x for individual cases, so no speedup or slowdown is
claimed from wall-clock numbers.

## Scope boundaries

- Only the `Plain` kernel representation is exercised. The `Masked`
  representation remains reserved and unsupported; no masking is implemented.
- No FPGA/ASIC or real Keccak hardware is involved. The hardware boundary in
  `pqcore-hw-backend::keccak` is exercised by its software accelerator only.
- `ParallelHash` batches four inner blocks through `permute_x4`, three through
  x4 with a dummy state, two through x2, and one through the portable scalar
  sponge. It buffers four blocks of at most `MAX_PARALLEL_BLOCK` (1024) bytes
  each, so a `ParallelHash` instance carries about 4 KiB of zeroizing block
  storage.
- No benchmark gates CI. If a gate is added later, it should compare
  deterministic Callgrind counts, never wall-clock time.
- These measurements say nothing about side-channel resistance. Constant-time
  evidence is tracked separately in `docs/CT_REVIEW.md`.

## Update 2026-12-22: explicit AVX2 x4 kernel

`pqcore-keccak-simd` now has an isolated AVX2 four-buffer kernel (runtime
CPUID-detected, scalar fallback). Re-measured on the same host with the same
commands:

| case | Ir | Bc | Bi | Ir/state | ratio vs scalar |
| --- | ---: | ---: | ---: | ---: | ---: |
| `keccak-permute-scalar` | 7,079,067 | 25,001 | 0 | 7,079 | 1.00x |
| `keccak-permute-x2` | 13,604,110 | 30,001 | 1,000 | 6,802 | 1.04x |
| `keccak-permute-x4` | 6,894,253 | 26,005 | 0 | 1,723 | 4.11x |

ParallelHash instruction counts: `parallelhash128-x4-1024x64` 12,144,442 vs
21,101,003 portable (-42.4%) and `parallelhash256-x4-1024x64` 17,492,142 vs
26,447,013 (-33.9%). The tables and discussion above are kept as the earlier
measurement record. The x2 case remains on the scalar loop on x86_64; on
aarch64 it uses a NEON kernel that is compile-checked but was not executed on
this x86_64 host. No side-channel claim is made.
