# XMSS/XMSS^MT benchmark record

Host: Intel Core i3-5005U @ 2.00 GHz, Linux x86_64, rustc 1.100.0
(2026-11-09), release profile (`opt-level = 3`, fat LTO). Date: 2026-12-21.
Run from `verification/bench`:

```text
./target/release/pqcore-bench wall xmss
./target/release/pqcore-bench callgrind xmss-wots-chain
./target/release/pqcore-bench callgrind xmss-verify
```

## Wall clock (median, distribution-free 95% interval)

| Case | Median ns/op | 95% interval |
| --- | ---: | ---: |
| `xmss-wots-chain-portable` | 1 237 343.8 | 984 949.4 - 2 659 802.1 |
| `xmss-wots-chain-simd` | 1 021 288.1 | 1 007 416.7 - 1 055 914.2 |
| `xmss-treehash-h5` | 395 215 529.5 | 380 097 660.5 - 450 934 615.5 |
| `xmss-verify-h5` | 6 238 356.1 | 6 033 834.1 - 7 717 853.3 |

Wall-clock numbers are noisy on this shared host and are informational only.
**No speedup is claimed.**

## Callgrind (deterministic, measured region only)

| Case | Ir | Bc | Bi |
| --- | ---: | ---: | ---: |
| `xmss-wots-chain-portable` | 73 644 209 | 3 725 142 | 23 061 |
| `xmss-wots-chain-simd` | 74 026 548 | 3 740 582 | 23 061 |
| `xmss-verify-h5` | 427 348 099 | 21 697 862 | 136 561 |

The lane backend is bit-identical but executes slightly more instructions
than the scalar reference; no performance claim is attached to it.

## Oracle corpus cost

Generating `testdata/xmss/oracle.txt` with the pinned C reference took about
two minutes for the eight covered sets; the h=10 XMSS root alone takes about
16 seconds in optimized C. Re-signing the full corpus with the pure-Rust
treehash took 26 minutes 49 seconds in release (dominated by the h=16 record).

## Memory budgets (targets vs. this implementation)

| Item | Target (plan) | This implementation |
| --- | --- | --- |
| XMSS verify stack | <= 16 KiB | WOTS public-key buffer (67*32 = 2144 B) plus single nodes; no heap. |
| BDS sign state | <= 16 KiB (h <= 20) | BDS is not implemented; signing recomputes the authentication path deterministically from the seeds, so no traversal state is stored. |
| XMSS^MT state | <= 32 KiB for 60/12 | Journal record 95 B; per-layer work is sequential. |

The BDS/fractal scheduler remains open. The index is journaled; tree state is recomputed because it is derivable, which is safe for index reuse but costs O(2^h') per signature at each layer.

## Traversal before/after (h = 10, d = 1, n = 32)

`verification/bench` cases `xmss-sign-h10-naive` and `xmss-sign-h10-cached`.

| Metric | Naive | Cached |
| --- | ---: | ---: |
| Wall median ns/op | 7 670 643 715 | 2 741 103 |

The cached Callgrind run reported an empty collection window (0 instructions
collected) and is not reported as a number. Space: the journal record grows
from 95 to 747 bytes (auth leaf 4 + auth tree 8 + 640-byte auth path); the
in-memory tree cache is 64 KiB per layer at h' = 10. Heights above 10 keep the
record but recompute.
