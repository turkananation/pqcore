# Property tests

Property tests live next to the code they exercise so they share the crate's
types and lints:

| Property | Location |
| --- | --- |
| Hash KATs and chunking equivalence | `pqcore-hash` tests |
| Sponge rates are bounded and aligned | `pqcore-hash/kani/proofs.rs` |
| NTT roundtrip and residue bounds | `pqcore-math` tests and `kani/proofs.rs` |
| Barrett/Montgomery bounds and congruence | `pqcore-math/kani/proofs.rs` |
| Secret containers compare and zeroize | `pqcore-secret` tests |
| DRBG determinism, limits, and reseed behavior | `pqcore-drbg` tests |
| Module lifecycle and error latching | `pqcore-module` tests |
| C ABI handles and pointer validation | `pqcore-ffi` tests |

This directory holds cross-crate harnesses when they outgrow a single crate.
No separate harness exists yet.
