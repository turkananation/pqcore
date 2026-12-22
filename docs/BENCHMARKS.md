# Benchmarks

Status: **measured on one host, not a performance or side-channel claim.**

This document records reproducible measurements of PQCore's ML-DSA and ML-KEM
polynomial kernels (portable, lane-structured SIMD, and the ML-DSA hardware
adapter over its software reference accelerator) and of full key generation,
signing, verification, encapsulation, decapsulation, and hashing.

Two kinds of numbers are recorded:

- **Callgrind instruction/branch counts** are deterministic for a fixed
  binary, input, and toolchain. They exclude case setup because the collection
  window is toggled around the measured loop by the Valgrind client-request
  shim.
- **Wall-clock medians** are noisy, especially on shared or virtualized hosts.
  The reported interval is a distribution-free order-statistic 95% interval
  for the median. Wall-clock numbers are informational and are never gated in
  CI.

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
cargo run --release --manifest-path verification/bench/Cargo.toml -- wall

# Deterministic Callgrind instruction/branch counts.
cargo run --release --manifest-path verification/bench/Cargo.toml -- callgrind

# Optional substring filter, for example only ML-DSA NTT cases.
cargo run --release --manifest-path verification/bench/Cargo.toml -- callgrind mldsa-kernel-ntt
```

The harness lives in `verification/bench` (its own workspace, never linked into
the module). Each case prepares deterministic inputs, opens a Callgrind
collection window around the measured loop, and returns a checksum so the
optimizer cannot delete the work. Kernel cases run 100 operations per sample;
full-operation cases run 1-20 depending on cost (see `verification/bench/src/cases.rs`).
Full-operation cases use ML-DSA-44 and ML-KEM-512; the parameter sets share the
same engine code. Hash cases use a 1024-byte message.

## Deterministic instruction counts (Callgrind)

`Ir` is instructions, `Bc` conditional branches, `Bi` indirect branches for the
whole measured region; `Ir/op` divides by the case's repetition count.

| case | Ir | Bc | Bi | Ir/op |
| --- | ---: | ---: | ---: | ---: |
| `mldsa-kernel-ntt-portable` | 8637826 | 563902 | 1 | 86378 |
| `mldsa-kernel-inv-ntt-portable` | 9866726 | 589502 | 1 | 98667 |
| `mldsa-kernel-pointwise-mul-portable` | 661630 | 28302 | 201 | 6616 |
| `mldsa-kernel-reduce-portable` | 86928 | 3302 | 1 | 869 |
| `mldsa-kernel-caddq-portable` | 282128 | 25702 | 1 | 2821 |
| `mldsa-kernel-csubq-portable` | 307728 | 25702 | 1 | 3077 |
| `mldsa-kernel-ntt-simd` | 7914626 | 264302 | 1 | 79146 |
| `mldsa-kernel-inv-ntt-simd` | 8664726 | 242002 | 1 | 86647 |
| `mldsa-kernel-pointwise-mul-simd` | 574328 | 3302 | 1 | 5743 |
| `mldsa-kernel-reduce-simd` | 86928 | 3302 | 1 | 869 |
| `mldsa-kernel-caddq-simd` | 215326 | 3302 | 1 | 2153 |
| `mldsa-kernel-csubq-simd` | 240926 | 3302 | 1 | 2409 |
| `mldsa-kernel-ntt-hw-software` | 8637826 | 563902 | 1 | 86378 |
| `mldsa-kernel-inv-ntt-hw-software` | 9866726 | 589502 | 1 | 98667 |
| `mldsa-kernel-pointwise-mul-hw-software` | 653430 | 27102 | 101 | 6534 |
| `mldsa-kernel-reduce-hw-software` | 86928 | 3302 | 1 | 869 |
| `mldsa-kernel-caddq-hw-software` | 282128 | 25702 | 1 | 2821 |
| `mldsa-kernel-csubq-hw-software` | 307728 | 25702 | 1 | 3077 |
| `mlkem-kernel-ntt-portable` | 2670526 | 116802 | 1 | 26705 |
| `mlkem-kernel-inv-ntt-portable` | 2992526 | 110402 | 1 | 29925 |
| `mlkem-kernel-base-mul-add-portable` | 906828 | 3302 | 1 | 9068 |
| `mlkem-kernel-reduce-portable` | 227734 | 3302 | 1 | 2277 |
| `mlkem-kernel-add-assign-portable` | 86928 | 3302 | 1 | 869 |
| `mlkem-kernel-sub-assign-portable` | 86927 | 3302 | 1 | 869 |
| `mlkem-kernel-sample-cbd-portable` | 157330 | 3302 | 1 | 1573 |
| `mlkem-kernel-ntt-simd` | 2555226 | 116702 | 1 | 25552 |
| `mlkem-kernel-inv-ntt-simd` | 2931326 | 100802 | 1 | 29313 |
| `mlkem-kernel-base-mul-add-simd` | 906828 | 3302 | 1 | 9068 |
| `mlkem-kernel-reduce-simd` | 227734 | 3302 | 1 | 2277 |
| `mlkem-kernel-add-assign-simd` | 86928 | 3302 | 1 | 869 |
| `mlkem-kernel-sub-assign-simd` | 86927 | 3302 | 1 | 869 |
| `mlkem-kernel-sample-cbd-simd` | 157330 | 3302 | 1 | 1573 |
| `mldsa-keygen-portable` | 4764061 | 464374 | 617 | 2382030 |
| `mldsa-sign-portable` | 10090191 | 920801 | 483 | 10090191 |
| `mldsa-verify-portable` | 61756148 | 6579242 | 4041 | 3087807 |
| `mldsa-keygen-simd` | 4584391 | 404970 | 585 | 2292195 |
| `mldsa-sign-simd` | 9375614 | 679449 | 405 | 9375614 |
| `mldsa-verify-simd` | 58736008 | 5487002 | 3641 | 2936800 |
| `mldsa-keygen-hw-software` | 4761401 | 464022 | 585 | 2380700 |
| `mldsa-sign-hw-software` | 10088722 | 919219 | 420 | 10088722 |
| `mldsa-verify-hw-software` | 61742808 | 6595262 | 3641 | 3087140 |
| `mlkem-keygen-portable` | 2532222 | 214352 | 176 | 506444 |
| `mlkem-encaps-portable` | 3015039 | 244867 | 201 | 603007 |
| `mlkem-decaps-portable` | 4105100 | 345972 | 211 | 821020 |
| `mlkem-keygen-simd` | 2509162 | 214332 | 176 | 501832 |
| `mlkem-encaps-simd` | 2994329 | 243417 | 201 | 598865 |
| `mlkem-decaps-simd` | 4069800 | 344032 | 211 | 813960 |
| `hash-sha3-256` | 4520028 | 480652 | 51 | 90400 |
| `hash-sha3-512` | 7041178 | 498652 | 51 | 140823 |
| `hash-shake128` | 4177180 | 475152 | 151 | 83543 |
| `hash-shake256` | 4527578 | 481202 | 151 | 90551 |
| `hash-hmac-sha256` | 6171540 | 317952 | 1 | 123430 |
| `hash-hmac-sha512` | 5187933 | 340852 | 101 | 103758 |

Re-measured 2026-12-21: 44 of the 53 rows reproduced the 2026-12-20 values
exactly; the nine ML-DSA full-operation rows were updated to the new counts
(their `Bc`/`Bi` are unchanged and the `Ir` deltas are below 0.2%). The
wall-clock table below was not re-recorded.

### What the counts show

- ML-DSA lane-structured NTT: 79,146 vs 86,378 instructions per forward NTT
  (-8.4%) and 2,643 vs 5,639 conditional branches (-53%). Inverse NTT is
  86,647 vs 98,667 (-12.2%). Pointwise multiply is 5,743 vs 6,616 (-13.2%).
- ML-DSA `reduce` is identical in both backends: the SIMD kernel applies the
  same scalar `reduce32` per coefficient. `caddq`/`csubq` are 2,153/2,409 vs
  2,821/3,077 instructions.
- ML-KEM lane-structured NTT is 25,552 vs 26,705 (-4.3%) and inverse NTT
  29,313 vs 29,925 (-2.0%). `base_mul_add` and `sample_cbd` are unchanged:
  `sample_cbd` delegates to the portable implementation, and the compiler
  generates the same code for the lane-structured multiply-accumulate on this
  host.
- Full operations through the SIMD kernel: ML-DSA-44 keygen -3.8%, sign -7.1%,
  verify -4.9%; ML-KEM-512 keygen -0.9%, encaps -0.7%, decaps -0.9%. These are
  modest differences, not speedup claims.
- The `hw-software` ML-DSA adapter matches the portable counts for NTT-family
  operations because it executes the portable reference accelerator; its
  pointwise-multiply count differs slightly because of the adapter's copy
  interface. It is an interface exercise, not hardware acceleration.

## Wall-clock timings

Release build, three warmup batches, 25 sampled batches, median of
per-operation times with the 95% order-statistic interval. Treat every value
as noisy. Measured 2026-12-20T09:43:27Z on the host above.

| case | median ns/op | 95% interval ns/op | samples |
| --- | ---: | ---: | ---: |
| `mldsa-kernel-ntt-portable` | 16641.6 | 16519.5 - 19831.3 | 25 |
| `mldsa-kernel-inv-ntt-portable` | 17793.2 | 17249.8 - 32043.6 | 25 |
| `mldsa-kernel-pointwise-mul-portable` | 1255.6 | 1249.2 - 1467.6 | 25 |
| `mldsa-kernel-reduce-portable` | 169.0 | 147.4 - 282.0 | 25 |
| `mldsa-kernel-caddq-portable` | 544.2 | 401.2 - 775.0 | 25 |
| `mldsa-kernel-csubq-portable` | 469.6 | 463.5 - 700.8 | 25 |
| `mldsa-kernel-ntt-simd` | 16637.3 | 16187.6 - 26925.6 | 25 |
| `mldsa-kernel-inv-ntt-simd` | 17313.8 | 15948.0 - 29710.2 | 25 |
| `mldsa-kernel-pointwise-mul-simd` | 1135.6 | 1126.8 - 1446.8 | 25 |
| `mldsa-kernel-reduce-simd` | 165.0 | 146.8 - 584.0 | 25 |
| `mldsa-kernel-caddq-simd` | 374.2 | 370.2 - 547.6 | 25 |
| `mldsa-kernel-csubq-simd` | 393.4 | 392.6 - 671.7 | 25 |
| `mldsa-kernel-ntt-hw-software` | 25260.1 | 16509.8 - 28298.7 | 25 |
| `mldsa-kernel-inv-ntt-hw-software` | 17365.9 | 17207.3 - 20082.1 | 25 |
| `mldsa-kernel-pointwise-mul-hw-software` | 1236.9 | 1230.0 - 1515.0 | 25 |
| `mldsa-kernel-reduce-hw-software` | 145.6 | 137.9 - 347.2 | 25 |
| `mldsa-kernel-caddq-hw-software` | 420.2 | 400.9 - 614.9 | 25 |
| `mldsa-kernel-csubq-hw-software` | 467.6 | 463.6 - 578.9 | 25 |
| `mlkem-kernel-ntt-portable` | 5409.7 | 5296.1 - 7466.0 | 25 |
| `mlkem-kernel-inv-ntt-portable` | 5832.6 | 5791.2 - 7543.4 | 25 |
| `mlkem-kernel-base-mul-add-portable` | 2457.8 | 2407.1 - 2551.7 | 25 |
| `mlkem-kernel-reduce-portable` | 448.8 | 448.5 - 501.2 | 25 |
| `mlkem-kernel-add-assign-portable` | 121.4 | 121.4 - 122.7 | 25 |
| `mlkem-kernel-sub-assign-portable` | 145.7 | 145.6 - 197.9 | 25 |
| `mlkem-kernel-sample-cbd-portable` | 257.1 | 257.0 - 359.0 | 25 |
| `mlkem-kernel-ntt-simd` | 5376.2 | 5320.8 - 6713.9 | 25 |
| `mlkem-kernel-inv-ntt-simd` | 6325.4 | 6261.7 - 7910.9 | 25 |
| `mlkem-kernel-base-mul-add-simd` | 2444.1 | 2438.5 - 2995.4 | 25 |
| `mlkem-kernel-reduce-simd` | 449.1 | 448.8 - 521.3 | 25 |
| `mlkem-kernel-add-assign-simd` | 121.4 | 121.3 - 123.4 | 25 |
| `mlkem-kernel-sub-assign-simd` | 145.7 | 145.7 - 227.4 | 25 |
| `mlkem-kernel-sample-cbd-simd` | 257.1 | 256.8 - 351.0 | 25 |
| `mldsa-keygen-portable` | 387820.5 | 384639.5 - 420318.0 | 25 |
| `mldsa-sign-portable` | 2199140.0 | 2165447.0 - 2623472.0 | 25 |
| `mldsa-verify-portable` | 701964.2 | 674332.2 - 1167705.5 | 25 |
| `mldsa-keygen-simd` | 686350.0 | 379488.5 - 761553.0 | 25 |
| `mldsa-sign-simd` | 2159183.0 | 2100339.0 - 3157043.0 | 25 |
| `mldsa-verify-simd` | 750119.4 | 654402.5 - 1165059.2 | 25 |
| `mldsa-keygen-hw-software` | 450496.0 | 384784.0 - 782102.5 | 25 |
| `mldsa-sign-hw-software` | 2184900.0 | 2164186.0 - 3874380.0 | 25 |
| `mldsa-verify-hw-software` | 745077.3 | 671315.8 - 1185558.9 | 25 |
| `mlkem-keygen-portable` | 145435.4 | 86011.0 - 154011.0 | 25 |
| `mlkem-encaps-portable` | 125260.0 | 122149.4 - 230836.2 | 25 |
| `mlkem-decaps-portable` | 197669.4 | 185129.2 - 314587.8 | 25 |
| `mlkem-keygen-simd` | 86971.6 | 86790.8 - 90215.6 | 25 |
| `mlkem-encaps-simd` | 124982.6 | 123728.0 - 147211.8 | 25 |
| `mlkem-decaps-simd` | 191146.0 | 188148.6 - 290355.4 | 25 |
| `hash-sha3-256` | 20865.8 | 12226.3 - 25880.7 | 25 |
| `hash-sha3-512` | 19724.6 | 19698.2 - 30265.3 | 25 |
| `hash-shake128` | 12724.9 | 11244.3 - 22657.2 | 25 |
| `hash-shake256` | 12367.4 | 12276.7 - 14782.8 | 25 |
| `hash-hmac-sha256` | 20143.2 | 19017.3 - 37270.9 | 25 |
| `hash-hmac-sha512` | 17860.7 | 17659.5 - 40615.4 | 25 |

## SLH-DSA kernel backends

Added 2026-12-20 for `pqcore-slhdsa` and `pqcore-slhdsa-simd`. The lane
backend batches independent WOTS+ chains, FORS leaves, and tree nodes; it has
no architecture intrinsics and no `unsafe`. These numbers measure the batched
kernel operations only, not full signing.

Environment: linux x86_64, Intel(R) Core(TM) i3-5005U CPU @ 2.00GHz (4 hardware
threads), rustc 1.100.0 (0ef1bc386 2026-11-09), Valgrind 3.22.0 (Callgrind).
Commands from the repository root:

```bash
cargo build --release -p pqcore-slhdsa-simd --bin slhdsa_bench --features bench --offline

# Wall-clock medians (101 samples per case, median shown).
./target/release/slhdsa_bench portable 101
./target/release/slhdsa_bench simd 101

# Deterministic instruction counts: one execution, one case.
valgrind --tool=callgrind --callgrind-out-file=/tmp/cg.portable.wots \
    ./target/release/slhdsa_bench portable 1 wots-sha2
```

Inputs are 128 independent operations per batch. WOTS cases use 128 chains
with `start + steps < w`; tree cases use 128 two-to-one node hashes.

Callgrind `Ir` for one execution:

| case | portable | simd |
| --- | ---: | ---: |
| `wots-sha2` | 10,525,784 | 10,513,824 |
| `tree-sha2` | 1,969,166 | 1,969,282 |
| `wots-shake` | 8,364,133 | 8,352,118 |
| `tree-shake` | 1,691,292 | 1,691,507 |

Wall-clock medians (101 samples):

| case | portable | simd |
| --- | ---: | ---: |
| `wots-sha2` | 1.832 ms | 1.698 ms |
| `tree-sha2` | 260.5 us | 262.8 us |
| `wots-shake` | 2.326 ms | 1.358 ms |
| `tree-shake` | 181.7 us | 184.8 us |

**No speedup is claimed or observed.** The lane backend is a structuring
backend: it performs the same hash work, and the measured instruction counts
are equal within a fraction of a percent. Wall-clock differences of this size
are noise. Wall-clock numbers on this shared host are noisy (the same case
varied by roughly 2x between runs) and are not a side-channel claim.
`-C target-cpu=native` and LTO can be enabled for local runs but are not
defaults because they change reproducibility.

## Scope boundaries

- Only the `Plain` kernel representation is benchmarked. The `Masked`
  representation remains reserved and unsupported; no masking is implemented.
- `hw-software` means a hardware-adapter interface executed by its software
  reference accelerator (ML-DSA in the tables below; the ML-KEM hardware
  boundary was added later and is not benchmarked here). No FPGA/ASIC is
  involved and no hardware acceleration is claimed.
- No benchmark gates CI. If a gate is added later, it should compare
  deterministic Callgrind counts, never wall-clock time.
- These measurements say nothing about side-channel resistance. Constant-time
  evidence is tracked separately in `docs/CT_REVIEW.md`.

## Explicit SIMD intrinsics (P1)

Added 2026-12-22. The isolated `intrinsics` modules of `pqcore-keccak-simd`,
`pqcore-mlkem-simd`, and `pqcore-mldsa-simd` now contain explicit AVX2
kernels on x86_64, selected by a cached CPUID/XGETBV check with the existing
lane/scalar code as fallback. `pqcore-keccak-simd` also contains an aarch64
NEON two-buffer kernel, which is compile-checked for
`aarch64-unknown-linux-gnu` but could not be executed on this x86_64 host.
NEON is mandatory on aarch64, so no runtime check is needed there.

Environment: linux x86_64, Intel(R) Core(TM) i3-5005U CPU @ 2.00GHz,
rustc 1.100.0 (0ef1bc386 2026-11-09), Valgrind 3.22.0 (Callgrind), measured
2026-12-22. The host is shared, so only the deterministic instruction counts
are reported here; no wall-clock claim is made.

Commands from the repository root:

```bash
# Keccak multi-buffer permutation counts.
CARGO_PROFILE_RELEASE_DEBUG=false \
  cargo run --release -p pqcore-keccak-simd --features bench --bin keccak_bench -- callgrind keccak-permute

# ML-KEM and ML-DSA kernel counts.
cargo run --release --manifest-path verification/bench/Cargo.toml -- callgrind mlkem-kernel
cargo run --release --manifest-path verification/bench/Cargo.toml -- callgrind mldsa-kernel
```

### Keccak-f[1600] multi-buffer

`Ir/state` divides the measured region by the repetitions and the states per
repetition.

| case | Ir | Bc | Bi | Ir/state | ratio vs scalar |
| --- | ---: | ---: | ---: | ---: | ---: |
| `keccak-permute-scalar` | 7,079,067 | 25,001 | 0 | 7,079 | 1.00x |
| `keccak-permute-x2` | 13,604,110 | 30,001 | 1,000 | 6,802 | 1.04x |
| `keccak-permute-x4` (AVX2) | 6,894,253 | 26,005 | 0 | 1,723 | 4.11x |

The x4 kernel is the first measured multi-buffer win: the AVX2 permutation of
four states costs about the same as one scalar permutation. The x2 case stays
on the generic lane-major scalar loop on x86_64 (on aarch64 it runs the NEON
kernel); the 1.04x difference is the lane-major loop shape, not a vector win.
ParallelHash inner blocks are batched four at a time, so they use the x4
kernel. The `keccak_bench gate` regression gate compares x4 against scalar per
state and passes (4.109x).

ParallelHash of 1024 bytes in 64-byte blocks, same host:

| case | Ir | Bc | Bi | Ir delta |
| --- | ---: | ---: | ---: | ---: |
| `parallelhash128-1024x64` (portable) | 21,101,003 | 1,568,112 | 3,501 | - |
| `parallelhash128-x4-1024x64` (AVX2) | 12,144,442 | 1,537,117 | 3,201 | -42.4% |
| `parallelhash256-1024x64` (portable) | 26,447,013 | 2,182,613 | 3,501 | - |
| `parallelhash256-x4-1024x64` (AVX2) | 17,492,142 | 2,151,417 | 3,201 | -33.9% |

### ML-KEM-512 polynomial kernel (portable vs AVX2)

`Ir`/`Bc`/`Bi` for the whole measured region, 100 operations per sample.

| operation | Ir portable | Bc portable | Bi | Ir AVX2 | Bc AVX2 | Bi | Ir delta | ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `ntt` | 2,670,526 | 116,802 | 1 | 1,673,055 | 103,506 | 1 | -37.4% | 1.60x |
| `inv-ntt` | 2,992,526 | 110,402 | 1 | 1,695,956 | 86,106 | 1 | -43.3% | 1.76x |
| `base-mul-add` | 906,828 | 3,302 | 1 | 109,162 | 1,806 | 1 | -88.0% | 8.31x |
| `reduce` | 227,734 | 3,302 | 1 | 37,156 | 1,806 | 1 | -83.7% | 6.13x |
| `add-assign` | 86,928 | 3,302 | 1 | 22,562 | 206 | 1 | -74.0% | 3.85x |
| `sub-assign` | 86,927 | 3,302 | 1 | 14,259 | 206 | 1 | -83.6% | 6.10x |
| `sample-cbd` | 157,330 | 3,302 | 1 | 157,330 | 3,302 | 1 | 0.0% | 1.00x |

`sample-cbd` deliberately delegates to the portable implementation and is
unchanged.

#### NTT branch regression and gate

The first AVX2 NTT measured 1,815,766 Ir but **128,106 Bc** against 116,802
portable: the feature probe, shape checks, and dispatch ran once per butterfly
block (255 per NTT). Support is now probed once per transform and the vector
layer loop runs without per-block checks, giving 1,673,055 Ir and 103,506 Bc
(both below portable). The gate is enforced by `mlkem_bench gate`
(`scripts/check-simd-counts.sh`), which fails when any AVX2 kernel operation
exceeds the portable implementation in Ir or Bc:

```bash
CARGO_PROFILE_RELEASE_DEBUG=false cargo run --release -p pqcore-mlkem-simd \
  --features bench --bin mlkem_bench -- gate
# gate mlkem-kernel-ntt: portable Ir 2688644 Bc 120008 Bi 1 | avx2 Ir 1780436 Bc 106705 Bi 0
# gate mlkem-kernel-inv-ntt: portable Ir 3013645 Bc 113608 Bi 1 | avx2 Ir 1788336 Bc 89305 Bi 0
# gate mlkem-kernel-base-mul-add: portable Ir 964995 Bc 6522 Bi 3 | avx2 Ir 176935 Bc 5027 Bi 3
# gate mlkem-kernel-reduce: portable Ir 295934 Bc 6508 Bi 1 | avx2 Ir 106086 Bc 5013 Bi 1
# gate mlkem-kernel-add-assign: portable Ir 155243 Bc 6515 Bi 2 | avx2 Ir 90895 Bc 3421 Bi 2
# gate mlkem-kernel-sub-assign: portable Ir 155242 Bc 6515 Bi 2 | avx2 Ir 82594 Bc 3421 Bi 2
# gate mlkem-kernel-sample-cbd: portable Ir 318802 Bc 4109 Bi 1 | avx2 Ir 318802 Bc 4109 Bi 1
# mlkem gate: passed (every AVX2 case has Ir and Bc at or below portable)
```

### ML-DSA-44 polynomial kernel (portable vs AVX2)

| operation | Ir portable | Bc portable | Bi | Ir AVX2 | Bc AVX2 | Bi | Ir delta | ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `ntt` | 8,637,826 | 563,902 | 1 | 4,518,557 | 248,206 | 1 | -47.7% | 1.91x |
| `inv-ntt` | 9,866,726 | 589,502 | 1 | 4,672,955 | 226,006 | 1 | -52.6% | 2.11x |
| `pointwise-mul` | 661,630 | 28,302 | 201 | 105,062 | 3,406 | 1 | -84.1% | 6.30x |
| `reduce` | 86,928 | 3,302 | 1 | 20,656 | 206 | 1 | -76.2% | 4.21x |
| `caddq` | 282,128 | 25,702 | 1 | 17,556 | 206 | 1 | -93.8% | 16.07x |
| `csubq` | 307,728 | 25,702 | 1 | 20,756 | 206 | 1 | -93.3% | 14.83x |

### Correctness and constant-time evidence

- Every intrinsic path is differentially tested against the portable kernel
  by the existing randomized and edge-case corpora, plus new in-module tests:
  vector modular arithmetic against the scalar functions on edge-value grids
  and randomized full-range pairs, ML-KEM reduction over a deterministic
  coefficient corpus, and butterfly blocks compared coefficient by
  coefficient.
- Valgrind Memcheck (ctgrind) scenarios `keccak-simd`, `simd`,
  `mlkem-kernel`, and `mldsa-simd` report no secret-dependent branches or
  addresses in both debug and release builds. AVX2 detection itself was
  verified to succeed under Valgrind, so the intrinsic paths are the ones
  exercised.
- Release disassembly of the Keccak bench contains the expected AVX2
  instructions (`vpxor`, `vpaddq`, `vpsllq`, `vpandn`, `vpermq`). A non-LTO
  aarch64 object of the same crate contains Advanced SIMD instructions
  (`eor v.16b`, `ushl v.2d`, `movi`, `orr v`), confirming the NEON path is
  code-generated even though it could not be executed here.
- Kani 0.68 can model the AVX2 intrinsics, but its stdarch model implements them
  with checked `simd_add`/`simd_mul` operations, so a harness over the kernels'
  intentional wrapping lanes fails even with `--no-overflow-checks`. No Kani
  harness is committed for the intrinsic bodies; the arithmetic identities are
  covered by the scalar unit tests above instead.
- These counts are dynamic evidence for fixed inputs, not a constant-time
  proof and not a side-channel claim.

### aarch64 NEON kernels executed under qemu-aarch64

NEON kernels now exist for Keccak (two-buffer), ML-KEM and ML-DSA (all
operations mirrored from AVX2, with vector-width 8 and 4 respectively). They
are executed under emulation, not merely compiled:

```bash
QEMU_LD_PREFIX=/usr/aarch64-linux-gnu \
CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER=aarch64-linux-gnu-gcc \
CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_RUNNER=qemu-aarch64 \
cargo test --target aarch64-unknown-linux-gnu -p pqcore-keccak-simd \
  -p pqcore-mlkem-simd -p pqcore-mldsa-simd --offline
```

All suites pass under qemu-aarch64 (qemu 8.2.2): Keccak 13 tests (including
the NEON-vs-scalar unit test), ML-KEM 7 tests (including new NEON arithmetic,
reduction, and base-multiply unit tests), ML-DSA 3 tests, and SLH-DSA 7 tests
(the four-way SHAKE sponge test and 6 differential tests). Callgrind counts are
not recorded for the emulated NEON path; the x86_64 AVX2 counts above are the
deterministic instruction-count evidence, and NEON has executable
differential/KAT evidence only. The NEON fix found by these tests (a
`VSHL`-based rotate that shifted the wrong direction) was caught by the
qemu-aarch64 differential run.

### HQC polynomial multiplication (PCLMULQDQ)

`pqcore-hqc-simd` now uses `PCLMULQDQ` for the Karatsuba base case: one
64x64 carry-less multiply replaces the 64-iteration bit loop. The path is
runtime CPUID-detected with the portable schoolbook as fallback, isolated in
`src/intrinsics/`, and bit-identical by construction (both XOR-accumulate).

Measured on the release differential test for HQC-256 with Callgrind
(`callgrind_annotate --inclusive=yes`), HqcKernel::mul inclusive:

| backend | Ir | Bc | Bi |
| --- | ---: | ---: | ---: |
| portable | 1,278,364,284 | 143,612,556 | 8,772 |
| PCLMULQDQ | 40,273,230 | 8,134,154 | 8,772 |

That is -96.9% instructions (31.7x) and -94.3% branches (17.7x). This is an
instruction-count result under Callgrind, not a wall-clock or side-channel
claim. All HQC differential tests pass for the three parameter sets.

### SLH-DSA four-way SHAKE (pqcore-slhdsa-simd)

The SLH-DSA SIMD kernel now batches the WOTS+ chain `F` hashes four at a time
through the Keccak x4 kernel: `pqcore-slhdsa-simd` depends on
`pqcore-keccak-simd` and drives a four-lane SHAKE256 sponge
(`src/multibuffer.rs`) whose per-lane output is unit-tested against
`pqcore_hash::Shake256`. Tree and FORS hashing still call the portable `H`/`T`.

Callgrind on the existing `slhdsa_bench wots-shake` case, one iteration
(whole-process counts, identical startup on both sides):

| backend | Ir | Bc | Bi |
| --- | ---: | ---: | ---: |
| portable | 8,364,803 | 657,632 | 2,571 |
| four-way SHAKE | 3,111,692 | 222,684 | 1,457 |

That is -62.8% instructions (2.69x), -66.1% branches, and -43.3% indirect
branches. The SHA-2 family and tree cases do not use the four-way path.

### Four-way SHA-2 and SHAKE256 multi-buffer

`pqcore-hash-simd` implements `pqcore_hash::multibuffer::MultibufferHash`
with a four-way SHA-256/SHA-512 driver: AVX2 on x86_64 behind a cached
CPUID/XGETBV probe, NEON on aarch64, and the portable per-lane hashers
elsewhere. `pqcore-keccak-simd` implements the same trait for SHAKE256 by
driving the existing x4 Keccak permutation (AVX2 on x86_64, NEON on
aarch64). Every lane is differentially tested against the one-shot hasher
over empty, block-boundary, multi-part, mixed-length, and randomized
messages, so the contract is bit-identical output, not approximate equality.

Commands from the repository root:

```bash
CARGO_PROFILE_RELEASE_DEBUG=false \
  cargo run --release -p pqcore-hash-simd --features bench --bin hash_bench -- callgrind
CARGO_PROFILE_RELEASE_DEBUG=false \
  cargo run --release -p pqcore-keccak-simd --features bench --bin keccak_bench -- callgrind shake256-mb
```

Four lanes, 1024-byte messages per lane, SHAKE256 output 32 bytes, 200
repetitions, Callgrind collection window around the case body only:

| case | Ir | Bc | Bi | Ir delta |
| --- | ---: | ---: | ---: | ---: |
| `sha256-mb-portable-1024` | 83,545,111 | 4,341,213 | 801 | - |
| `sha256-mb-simd-1024` (AVX2) | 33,930,740 | 2,962,617 | 1 | -59.4% (2.46x) |
| `sha512-mb-portable-1024` | 61,399,111 | 4,057,213 | 1,601 | - |
| `sha512-mb-simd-1024` (AVX2) | 27,586,538 | 2,813,617 | 201 | -55.1% (2.23x) |
| `shake256-mb-portable-1024` | 72,340,314 | 7,698,613 | 1,601 | - |
| `shake256-mb-simd-1024` (AVX2) | 25,066,940 | 2,604,817 | 201 | -65.3% (2.89x) |

These are deterministic Callgrind instruction counts on one host, not
wall-clock timings and not a side-channel claim: fewer instructions for these
inputs do not prove data-independent behaviour for every input, and
Callgrind does not model caches, branch predictors, or speculation. Both
crates are `no_std`. `pqcore-hash-simd` builds for
riscv32imac-unknown-none-elf, thumbv7em-none-eabihf, and
aarch64-unknown-linux-gnu; the NEON kernels were executed under
qemu-aarch64 but not measured, so the table above is the AVX2 host only.

### LMS/XMSS four-way WOTS+ and tree hashing

`LmsKernel`/`XmssKernel` now also expose `chain_batch_with` and
`tree_hash_batch_with` (plus `ltree_batch_with` for XMSS), which take
`&impl MultibufferHash`. Their default bodies call the existing portable
methods, so every existing caller and byte output is unchanged.
`PortableLmsKernel`/`PortableXmssKernel` override them with a four-way driver,
and `pqcore-lms-simd`/`pqcore-xmss-simd` select `pqcore-hash-simd` for SHA-256
parameter sets and `pqcore-keccak-simd` for SHAKE256 sets.

Commands from the repository root:

```bash
CARGO_PROFILE_RELEASE_DEBUG=false \
  cargo run --release -p pqcore-lms-simd --features bench --bin lms_bench -- callgrind
CARGO_PROFILE_RELEASE_DEBUG=false \
  cargo run --release -p pqcore-xmss-simd --features bench --bin xmss_bench -- callgrind
```

LM-OTS: 67 chains with 4-7 steps each, and 8 tree nodes; 100 repetitions.
XMSS: 67 WOTS+ chains with 4-7 steps each, and 8 tree nodes; 100 repetitions.
Callgrind collection window around the case body only.

| case | Ir | Bc | Bi | Ir delta |
| --- | ---: | ---: | ---: | ---: |
| `lms-chain-sha256-portable` | 242,059,751 | 12,214,928 | 73,509 | - |
| `lms-chain-sha256-simd` | 119,707,479 | 10,550,732 | 47,109 | -50.5% (2.02x) |
| `lms-chain-shake256-portable` | 369,922,551 | 27,959,228 | 110,209 | - |
| `lms-chain-shake256-simd` | 138,256,770 | 13,482,232 | 57,409 | -62.6% (2.68x) |
| `lms-tree-sha256-portable` | 10,123,625 | 516,227 | 810 | - |
| `lms-tree-sha256-simd` | 4,069,790 | 318,831 | 1,010 | -59.8% (2.49x) |
| `lms-tree-shake256-portable` | 8,898,025 | 825,827 | 1,610 | - |
| `lms-tree-shake256-simd` | 3,216,081 | 342,431 | 1,210 | -63.9% (2.77x) |
| `xmss-chain-sha2-portable` | 1,396,615,190 | 71,293,045 | 330,406 | - |
| `xmss-chain-sha2-simd` | 611,739,524 | 48,307,549 | 76,706 | -56.2% (2.28x) |
| `xmss-chain-shake256-portable` | 1,259,210,390 | 123,700,645 | 440,506 | - |
| `xmss-chain-shake256-simd` | 493,316,415 | 53,564,749 | 107,606 | -60.8% (2.55x) |
| `xmss-tree-sha2-portable` | 45,775,667 | 2,370,174 | 9,612 | - |
| `xmss-tree-sha2-simd` | 18,675,291 | 1,515,678 | 1,612 | -59.2% (2.45x) |
| `xmss-tree-shake256-portable` | 37,798,067 | 3,867,774 | 12,812 | - |
| `xmss-tree-shake256-simd` | 14,106,782 | 1,583,278 | 2,412 | -62.7% (2.68x) |

Same caveat as above: these are Callgrind instruction counts on one host for
these inputs, not wall-clock timings and not a side-channel claim. One LMS
tree case has slightly more indirect branches after batching
(`lms-tree-sha256`: 810 to 1,010); the instruction and conditional-branch
counts are lower in every row.

### Remaining gaps

- HQC has no NEON path: aarch64 polynomial multiply would need `PMULL` from
  the optional crypto extension, which is not part of the baseline and has no
  `no_std` runtime probe here.
- `sample_cbd` and the ML-KEM `permute_x2` case on x86_64 are unchanged.
