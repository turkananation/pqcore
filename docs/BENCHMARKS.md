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
