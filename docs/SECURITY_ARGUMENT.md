# ML-KEM security argument and proof obligations

Status: **argument map, not a proof.** This document separates what the
repository demonstrates from what would be needed to claim IND-CCA2 security
of ML-KEM or of this implementation. Nothing here is a validation or
certification claim.

## Construction as implemented

FIPS 203 ML-KEM with the Fujisaki-Okamoto (FO) transform and implicit
rejection (`crates/algos/pqcore-mlkem/src/engine.rs`):

- Key generation: `(rho, sigma) = G(d || k)`, `A_hat` from XOF(rho),
  `(s, e)` from PRF(sigma, nonce), `t = A*s + e`, public key `t_hat || rho`,
  secret key `s_hat || pk || H(pk) || z`.
- Encapsulation: `m` from the caller's message, `(K', r) = G(m || H(pk))`,
  `c = K-PKE.Encrypt(pk, m, r)`, shared secret `K'`.
- Decapsulation: `m' = K-PKE.Decrypt(sk, c)`, `(K'', r') = G(m' || H(pk))`,
  `c' = K-PKE.Encrypt(pk, m', r')`, `K_bar = J(z || c)`, and
  `K = if c == c' { K'' } else { K_bar }`, selected branchlessly.

Hash roles: `G = SHA3-512`, `H = SHA3-256`, `J = SHAKE256`,
`PRF = SHAKE256`.

## Security goal

IND-CCA2 for the KEM: an adversary with encapsulation and decapsulation
oracles cannot distinguish the real shared secret from a random one for a
challenge ciphertext, except with negligible advantage.

## Assumptions the published reduction uses

1. MLWE (and, for the module variant, Module-LWE) hardness for the
   parameter set's ring and dimensions.
2. The FO transform's conditions: `G`, `H`, `J`, and `PRF` behave as
   independent random oracles (or the sponge is modelled accordingly).
3. Correctness: decapsulation of a valid ciphertext recovers the same
   shared secret except with negligible probability `delta`.
4. The re-encryption check compares the entire ciphertext.
5. Implicit rejection derives `K_bar` from `z` and the received ciphertext.

These are mathematical assumptions about the scheme, not properties that
this codebase proves.

## Proof obligations and current evidence

| ID | Obligation | Evidence in this repository | Status |
| --- | --- | --- | --- |
| O1 | Correctness for valid ciphertexts | 3000 Dart KAT records, roundtrip tests in `pqcore-mlkem/tests/kem.rs` | Tested, not proved |
| O2 | FO re-encryption check selects `K'` iff `c == c'` | `fo_implicit_rejection_selection_is_conditional` Kani proof over masks; ctgrind invalid-ciphertext scenarios; `ct_n`/`ss_n` KAT records | Semantic proof for the mask/select pattern; not a proof of the surrounding code |
| O3 | Implicit rejection uses `J(z || c)` | `ct_n`/`ss_n` KAT records; source review | Tested, not proved |
| O4 | Hash domain separation (`G`, `H`, `J`, `PRF`) | FIPS 202 corpus, CASTs, independent oracle differentials | Tested |
| O5 | Ciphertext check covers the whole ciphertext | `eq_bytes` over full slices, Kani `eq_bytes_matches_slice_equality` | Proved for the comparison helper |
| O6 | Public-key and secret-key input checks | `pqcore-mlkem/tests/validation.rs`, ACVP key-check groups | Tested |
| O7 | IND-CCA2 reduction | None | **Absent**: would require a machine-checked cryptographic proof |
| O8 | This Rust code refines the FIPS 203 specification | KATs against the Dart reference, kernel differential tests against FIPS formulas | Tested, not a refinement proof |

## Implementation correspondence

- End-to-end: byte-for-byte agreement with the Dart `pqcrypto` reference on
  3000 KAT records and 240 ACVP-style cases.
- Kernel level: `pqcore-math/tests/mlkem_kernel.rs` compares NTT/INTT to a
  schoolbook negacyclic convolution, compression to the FIPS 203 floor
  formula, CBD to its definition, and encodings to round-trip and modulus
  rules. A five-product accumulation test covers the documented accumulator
  bound.
- Hash level: NIST FIPS 202 corpus plus independent oracle differentials.

These are differential tests. They do not prove that every input maps to the
specification's output.

## Side-channel obligations

IND-CCA2 is a black-box notion; real implementations additionally need to
resist key-recovery side channels.

| Obligation | Evidence | Status |
| --- | --- | --- |
| No secret-dependent branches in exercised paths | ctgrind over 42 scenarios x 2 profiles (hashes, ML-KEM all levels valid/invalid plus kernel/validation, SIMD, ML-DSA NTT/rounding/packing and keygen/sign/verify paths, SLH-DSA, HQC, FN-DSA kernel/hash, and LMS/XMSS kernel paths); Callgrind instruction/branch counts identical across secret classes for 19 gated scenarios | Dynamic evidence for those inputs, not a proof |
| Mask/select identities | Kani harnesses in `pqcore-ct/kani` | Proved for the helpers |
| Secret zeroization | `docs/ZEROIZATION.md`, Miri, unit tests | Audited and tested, residual risks listed |
| Timing independence for all inputs/targets | Informational Welch t harness (`verification/ct`) | **Absent as a proof**; timing harness is noisy and informational only |

## What would raise assurance

1. A machine-checked EasyCrypt or CryptoVerif proof of the ML-KEM FO
   reduction under stated assumptions.
2. A refinement proof connecting this Rust implementation to the
   specification (for example via hax/hacspec extraction).
3. A verified constant-time analysis over the compiled code for each target.
4. NIST ACVP/CAVP evidence and a CMVP review.

None of these exists in this repository.

## Non-claims

- No IND-CCA2 proof is claimed.
- No formal constant-time proof is claimed.
- No FIPS 140-3 validation, ACVP certificate, or CMVP status is claimed.
- Passing KATs does not imply security; it only bounds implementation error.
