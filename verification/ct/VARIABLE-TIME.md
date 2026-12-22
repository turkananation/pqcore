# Variable-time operations (PQC-CT-005)

Every intentionally variable-time operation is listed here with its
justification. Constant-time helpers are in `pqcore-ct`; secret containers are
in `pqcore-secret`.

| Operation | Location | Why it is variable-time | Justification |
| --- | --- | --- | --- |
| `pow_mod` loop | `pqcore-math` | Iterates only over significant exponent bits | Exponent is a public NTT root or public modulus-derived value; never a secret |
| NTT root checks | `pqcore-math` | Branches on length and modulus divisibility | Parameters are public |
| Barrett bound check | `pqcore-math` | Rejects values outside the documented bound | Callers guarantee the bound; the branch is a contract violation path |
| `eq_bytes` length check | `pqcore-ct` | Returns immediately on unequal lengths | Length is public metadata, not secret |
| SHA-2/SHA-3 padding | `pqcore-hash` | Padding length depends on message length | Message length is public; compression rounds are fixed |
| DRBG output loop | `pqcore-drbg` | Iterates over the requested output length | Request length is public |
| FFI length validation | `pqcore-ffi` | Branches on pointer nullness and length | Pointer validity and length are part of the ABI contract |
| CSR encoding | `pqcore-device` | Output length depends on CN/key/signature lengths | All encoded values are public |
| Index reserve | `pqcore-device` | Reads and compares the durable OTP counter | The counter is provisioning state, not a key; anti-reuse is the goal |
| Failover decisions | `pqcore-module` | Branches on fault kind and lifecycle | Operational state is public |
| ML-DSA signing rejection loop, including `max_norm` selects and norm comparisons | `pqcore-mldsa` (`engine.rs`) | Retries until the norm bounds accept a candidate; `max_norm` keeps a running maximum with a select and the bound comparisons branch on secret-derived norms | Inherent to FIPS 204 rejection sampling; bounded at 1000 attempts. The timing reveals only the number of rejected candidates, a documented property of the standard; the accepted signature distribution is independent of rejected ones |
| ML-DSA sampler rejection | `pqcore-mldsa` | Rejects XOF candidates outside a range | Inherent to FIPS 204 Algorithms 6, 7, 27, 28, and 32 to 34; the loop bound is part of the sampler design and no other operation branches on the sampled values |
| ML-DSA verification hint path | `pqcore-mldsa` | Branches on the decoded hint and high bits | Verification handles only public data (public key, message, signature) |
| ML-KEM `sample_ntt` rejection loop | `pqcore-mlkem` (`engine.rs:301-320`) | Rejects XOF candidates at or above `q` until 256 coefficients are accepted | Inherent to FIPS 203 Algorithm 7 (SampleNTT); the XOF input is `rho`, the public matrix seed, so the loop count is public |
| HQC `SampleSupport1` fixed-weight sampler | `pqcore-hqc` (`poly.rs`, `sample_support1`) | Rejects XOF candidates until the required Hamming weight is reached | Inherent to the HQC specification; the loop count depends on the secret XOF output. The non-rejecting sampler used during encapsulation has fixed loop bounds |
| ML-DSA secret-key decode validation | `pqcore-mldsa` (`packing.rs`, `decode_eta`) | One final branch on the accumulated range-violation bit after scanning every coefficient | The scan is branchless and index-independent (no early return), so only aggregate key validity is revealed, which the API returns anyway. Not covered by ctgrind (no `sk_decode` scenario) |
| ML-DSA hint encoding and counting | `pqcore-mldsa` (`packing.rs` `encode_hint`, `engine.rs` `count_hints`) | Branches and iterates on nonzero hint coefficients | Hint bits and their count are published in the signature, so the leak is bounded by public output |
| ML-KEM message addition narrowing | `pqcore-mlkem` (`engine.rs`, `add_message`) | Previously used `u16::try_from(bit).unwrap_or(0)` | Fixed: the mask now uses infallible branchless narrowing, `u16::from(bit.to_le_bytes()[0])`; no open exception remains |
| HMAC key-length preprocessing | `pqcore-hash` (`hmac.rs:60,85`) | Hashes the key first when it is longer than the block size | Key length is public metadata, not the key value |
| HMAC verification tag branch | `pqcore-hash` (`hmac.rs:113,129`) | Branches on the constant-time tag comparison result | Reveals only pass/fail, which the API returns as success or `AuthenticationFailed` |
| Bit-sponge output extraction | `pqcore-hash` (`bits.rs:202`) | Converts a masked bit to `u8` | `BitSponge` is used only by test-vector tooling and tests, not by production algorithms |
| Generic modular helpers | `pqcore-math` (`modular.rs`, `poly.rs`, `ntt.rs`) | `add_mod`/`sub_mod` branch on the reduction, `mul_mod` uses 64-bit division, `Montgomery::reduce` conditionally subtracts, `poly::negate` branches on zero/range, and `ntt::validate` checks values | No production caller today (tests and Kani only; `pqcore-hw-backend` is test-only), and they are not approved for secret inputs: `mul_mod`'s division is variable-latency if ever fed secrets |
| ML-KEM pairwise check | `pqcore-mlkem` (`lib.rs`) | Branches on the constant-time shared-secret comparison | Reveals only pass/fail for the key pair, which the API returns as success or `SelfTestFailed` |
| FN-DSA signing rejection loop and norm check | `pqcore-fndsa` (`sign.rs`) | Retries candidates until the squared norm is below the standard's bound; the attempt count depends on secret sampler output | Inherent to Falcon/FIPS 206 signing; the accepted signature distribution is independent of rejected candidates (argument recorded in `docs/planning/FN_DSA.md` Section 6). Bounded at 2^20 attempts. Not ctgrind-covered |
| FN-DSA padded-signature retry | `pqcore-fndsa` (`engine.rs`, `sign_padded`) | Re-runs signing with fresh sampler randomness until the compressed signature fits the fixed padded length | Fixed-length API requirement; the attempt count depends on secrets. Not ctgrind-covered |
| FN-DSA Gaussian sampler and LDL tree | `pqcore-fndsa` (`sampler.rs`, `fft.rs`) | Rejection sampling, secret-dependent table indices, and comparisons in the LDL tree | Secret-dependent by construction; the reference implementation's constant-time aim is an upstream design claim, not a PQCore proof. Not ctgrind-covered |
| FN-DSA key generation | `pqcore-fndsa` (`keygen.rs`) | The NTRU solve and key rejection iterate a seed-dependent number of times | Key generation is inherently variable-time; the FN-DSA registry rows stay `draft`. Not ctgrind-covered |
| `fp_div` | `pqcore-fndsa` (`fp.rs`) | Bit-by-bit division performs a conditional subtract per round | Variable latency on secret operands. Used only in signing's LDL tree (already variable-time) and in tests; recorded in `FIXED_POINT.md`. Not ctgrind-covered |
| FN-DSA `trim_i8`/`modq` codecs | `pqcore-fndsa` (`codec.rs`) | Range and canonicality checks branch on the encoded values | Aggregate validity only: a `fndsa-codec` ctgrind run reports five contexts in `trim_i8_encode`, `trim_i8_decode`, and `modq_encode`, so the scenario is deliberately not gated. The `comp` format is variable-length by construction |
| LMS/XMSS state and signing | `pqcore-lms`, `pqcore-xmss` (`state.rs`) | Journal index checks, record authentication, and traversal branch on stored state and the secret authentication key | Key generation and signing are non-approved development features (SP 800-208 restricts them to hardware). Verification handles public data only. Not ctgrind-covered beyond the kernel scenarios |

## Constant-time mechanisms

- No secret-dependent branches, indices, or early returns in algorithm logic.
- Masks and selects from `pqcore-ct` (branch-free, wrapping arithmetic,
  optimization barriers). Mask correctness is unit-tested and proved for the
  mask identities where Kani harnesses exist.
- Secret-dependent modular reduction is branchless: Barrett performs two masked
  subtractions; Montgomery performs one masked subtraction.
- The ML-KEM, ML-DSA, SLH-DSA, Keccak, and HQC SIMD kernels and the hardware
  adapters (software accelerators) are bit-identical reimplementations of the
  reviewed scalar kernels; they add no variable-time operation.
- Secret types do not implement `Eq`, `Ord`, `Index`, `Copy`, or a
  content-revealing `Debug`.
- The `Masked` kernel representation is reserved but unsupported.

## Limitations

Software constant time is best effort across compilers and targets. The
informational Welch t harness in `verification/ct/src/bin/timing.rs` is noisy
and is not a proof; ctgrind covers the exercised secret-marked scenarios only,
and the Callgrind count comparison is equally dynamic evidence for the
exercised inputs. Disassembly review of hot paths is a review activity, not an
automated gate; the 2026-12-20 multi-target review is recorded in
`docs/CT_REVIEW.md` for commit `c91eeef`. Side-channel resistance in hardware
is out of scope.
