# LMS/HSS benchmark record

Host: Intel Core i3-5005U @ 2.00 GHz, Linux x86_64, rustc 1.100.0
(2026-11-09), release profile (`opt-level = 3`, fat LTO). Date: 2026-12-21.
Run from `verification/bench`:

```text
./target/release/pqcore-bench wall lms
./target/release/pqcore-bench callgrind lms-lmots-chain
./target/release/pqcore-bench callgrind lms-verify
```

## Wall clock (median, distribution-free 95% interval)

| Case | Median ns/op | 95% interval |
| --- | ---: | ---: |
| `lms-lmots-chain-portable` | 231 298.1 | 193 820.3 - 472 227.2 |
| `lms-lmots-chain-simd` | 201 935.1 | 199 593.1 - 346 732.1 |
| `lms-treehash-h5` | 546 919 303.5 | 511 295 243.0 - 581 773 986.5 |
| `lms-verify-h5` | 9 850 154.2 | 9 484 896.4 - 10 396 955.8 |

Wall-clock numbers are noisy on this shared 2-core host and are informational
only. The SIMD-vs-portable difference is inside the noise; **no speedup is
claimed**.

## Callgrind (deterministic, measured region only)

| Case | Ir | Bc | Bi |
| --- | ---: | ---: | ---: |
| `lms-lmots-chain-portable` | 12 842 651 | 636 582 | 3 861 |
| `lms-lmots-chain-simd` | 13 154 751 | 660 962 | 3 861 |
| `lms-verify-h5` | 681 165 347 | 33 755 682 | 204 461 |

The lane-structured backend executes about 2.4% more instructions than the
scalar reference for the same bit-identical output; it is a correctness and
structure seam, not an optimization claim.

## Memory budgets (targets vs. this implementation)

| Item | Target (plan) | This implementation |
| --- | --- | --- |
| LMS verify stack | <= 8 KiB | Fixed buffers only: one 32-byte node, one 64-byte pair, one 32-byte hash; parameter arrays are not heap-allocated. |
| HSS sign state | <= 128 KiB worst case | Journal record 119 B; a `TreeCache` is 2047*32 = 64 KiB at n = 32 and is only materialized for h <= 10. No 2 GiB cache is ever allocated implicitly. |
| Key generation temporary | O(h*n) stack | Treehash stack is 26 nodes (832 B) plus WOTS buffers. |

Heights above 10 use deterministic recomputation (O(2^h) per authentication path) rather than a cache, exactly so that h = 25 cannot allocate 2 GiB silently.
