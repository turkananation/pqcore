# FN-DSA (FIPS 206 / Falcon) implementation plan

Status: **planning only.** This document changes no code, no registry row, and
no existing document. It makes no validation, certification, security, or
side-channel claim. FN-DSA is implemented for future FIPS 140-3 validation
only if and when that work happens; today nothing is validated.

| Field | Value |
| --- | --- |
| Algorithm | FN-DSA (Falcon), signature |
| Standard | FIPS 206; no public draft found as of 2026-12-20 |
| Registry rows | `FN-DSA-512` (id 21), `FN-DSA-1024` (id 22), both `draft` |
| Crate today | `crates/algos/experimental/pqcore-fndsa` (typed `Unsupported`) |
| Boundary | Outside `pqcore-module`; never reachable from the module |
| Specification basis | Falcon v1.2 ("round 3") specification |
| Plan date | 2026-12-20 |

## 1. Scope and non-goals

### Scope

Plan a complete, typed FN-DSA implementation for the two parameter sets the
registry already names, following the same path as ML-KEM, ML-DSA, and
SLH-DSA: portable core, official-corpus tests, kernel/backend split,
hardware interface seam, constant-time evidence, benchmarks, and documents.
The first deliverable stays in `crates/algos/experimental/` because FIPS 206
is not final.

### Non-goals

- No approved or `approved-conditional` registry row, no module service, no
  CAVP/ACVP certificate, no CMVP submission in this plan.
- No claim that FN-DSA or Falcon is secure, or that this implementation will
  be secure, beyond the published cryptanalysis of the scheme.
- No masked implementation, no hardware accelerator, no claim of speedup.
- No claim of constant-time behavior. Floating-point and Gaussian sampling
  are explicitly hostile to that claim (Section 6).
- No guessing at FIPS 206-only encodings, domain separation, context
  handling, or pre-hash variants before the draft is public.

### Parameter sets and byte sizes

Falcon v1.2 values below are exact and pinned. FIPS 206 may rename, add, or
change encodings; every value is therefore provisional for FN-DSA.

| Property | FN-DSA-512 (Falcon-512) | FN-DSA-1024 (Falcon-1024) |
| --- | ---: | ---: |
| `n` (ring degree) | 512 | 1024 |
| `q` | 12289 | 12289 |
| `phi` | `x^512 + 1` | `x^1024 + 1` |
| Public key bytes | 897 | 1793 |
| Secret key bytes (encoded) | 1281 | 2305 |
| Padded signature bytes | 666 | 1280 |
| Compressed signature, measured mean | 651.59 | 1261.06 |
| Compressed signature, theoretical max | 752 | 1462 |
| Constant-time signature format | 809 | 1577 |
| Max signature squared norm `floor(beta^2)` | 34 034 726 | 70 265 242 |
| Gaussian parameter `sigma` | 165.736617183 | 168.388571447 |
| NIST security level targeted | I | V |

Notes:

- Public key = one header byte plus `14n` bits.
- Secret key = one header byte, `f` and `g` at 6 bits (n=512) or 5 bits
  (n=1024), and `F` at 8 bits; `G` is recomputed from the NTRU equation.
- The 666/1280 "padded" format is the fixed-length compressed encoding used
  by the specification's `FALCON_SIG_PADDED` mode. The compressed format is
  variable-length; the CT format is larger and is meant for secret messages.
  The typed PQCore API should use the padded fixed-length format so that a
  signature type is `SignatureBytes<666>` or `SignatureBytes<1280>`.
- Reference temporary sizes for budgeting (from `falcon.h`): signing
  `FALCON_TMPSIZE_SIGNDYN` is 39 943 / 79 879 bytes, keygen temporary is
  15 879 / 31 751 bytes, verification temporary is 4 097 / 8 193 bytes, and
  an expanded private key is 57 352 / 122 888 bytes. These are upstream
  upper bounds, not PQCore measurements.

### Registry status

`registry/algorithms.toml` rows 21 and 22 record `standard = "FIPS 206
(draft)"`, `security_category = 0` (not asserted), `approval = "draft"`,
empty evidence, and no CAVP certificate. That is correct for planning:
the rows must stay `draft` until the standard is final and real external
evidence exists. `security_category` must not be filled from the Falcon
table without a FIPS 206 decision; Falcon targets levels I and V, but the
registry's category is a PQCore assertion, not a copy of a submission table.

### Standards status (researched 2026-12-20)

- NIST's PQC project page states that Falcon and HQC were selected and that
  standardization is underway:
  <https://csrc.nist.gov/projects/post-quantum-cryptography>.
- There is no public FIPS 206 page at
  <https://csrc.nist.gov/pubs/fips/206> (HTTP 404 on 2026-12-20). The same
  URL pattern returns 200 for FIPS 203, 204, and 205, so the 404 is evidence
  of absence, not a broken check.
- `PQCORE_SCAFFOLD.md` records a secondary source, dated 2026-12-10, saying
  the initial public draft has not been published. This plan treats that as
  consistent with the CSRC check above.
- **Unverified:** the eventual FIPS 206 parameter names, encodings, seed
  lengths, context/pre-hash support, and whether any Falcon v1.2 behavior
  changes. The plan isolates those decisions (Section 4).

## 2. Authoritative sources and corpora

Every corpus is consumed in full by the harness; no record is sampled. A
corpus may only be checked in under `testdata/fndsa/` with a `README.md`
recording origin, license, SHA-256 of every file, field format, and the
consuming harness (the repository's vector-provenance rule).

| Source | URL | Pin / status |
| --- | --- | --- |
| Falcon specification v1.2 | <https://falcon-sign.info/falcon.pdf> | SHA-256 `f887f3f9f367c664fb36639a830bf24390f19b3505abeac2e2c076fd1ad6c6f3` (fetched 2026-12-20) |
| Falcon round-3 submission package (spec, reference code, KATs) | <https://falcon-sign.info/falcon-round3.zip> | SHA-256 `d625407dbda9e5835f610aaeba1147e029988a6610e0107dfd292033138e1d47` (fetched 2026-12-20) |
| Falcon reference implementation archive | <https://falcon-sign.info/Falcon-impl-20211101.zip> | Not fetched; URL unverified beyond the site listing |
| Falcon-512 KAT | `falcon-round3/KAT/falcon512-KAT.rsp` in the package | 100 records; SHA-256 `dd75c946fdedef4ec46a2bee7e10c65c9126f1a839b9ced6921fd45f7354b5cd` |
| Falcon-1024 KAT | `falcon-round3/KAT/falcon1024-KAT.rsp` | 100 records; SHA-256 `036a0bf5260573cec44977284dfef756cd1143db9961b981bd1fb55828acb20d` |
| KAT request files | `falcon-round3/KAT/falcon{512,1024}-KAT.req` | Both SHA-256 `81ff60e3ef698751e5572f0bb7f831f069605229c220ee1cf27a92572d6ebc7e` |
| Sampler test vectors | `falcon-round3/Supporting_Documentation/additional/test-vector-sampler-falcon{512,1024}.txt` | In the pinned package |
| Falcon Python oracle | <https://github.com/tprest/falcon.py> | Not fetched; independent oracle candidate |
| PQClean Falcon | <https://github.com/PQClean/PQClean/tree/master/crypto_sign/falcon-512> (also `falcon-1024`, `falcon-padded-512`, `falcon-padded-1024`) | Paths verified via GitHub API 2026-12-20 |
| NIST ACVP corpus | <https://github.com/usnistgov/ACVP-Server> | **None for FN-DSA.** `gen-val/json-files` has ML-KEM, ML-DSA, SLH-DSA, LMS directories but no Falcon/FN-DSA (recursive tree checked 2026-12-20) |
| ACVP protocol draft | <https://github.com/usnistgov/ACVP> | **None for FN-DSA** in `src/` (checked 2026-12-20) |
| Wycheproof | <https://github.com/C2SP/wycheproof> | **None for Falcon/FN-DSA** in `testvectors_v1` (recursive tree checked 2026-12-20) |

The KAT `.rsp` records contain `count`, `seed`, `mlen`, `msg`, `pk`, `sk`,
`smlen`, and `sm`. The NIST API aggregate `sm` is `2-byte length || 40-byte
nonce || message || variable compressed signature`; the typed API should
strip that framing and test the canonical signature separately.

## 3. Reuse boundaries

| PQCore component | Reused for FN-DSA | New work |
| --- | --- | --- |
| `pqcore-hash` | SHAKE256 (hash-to-point, seed expansion, RNG/KAT), SHA-2 only if FIPS 206 requires it | Domain-separation wrappers owned by the FN-DSA crate |
| `pqcore-secret` | `SecretBytes<N>`, `zeroize_volatile`, word helpers | f64/FFT temporaries are zeroized through a byte view (or a new audited f64 helper) |
| `pqcore-ct` | masks, selects, `optimization_barrier`; `select_u64` over `f64::to_bits()` for branchless sampler decisions | Any new f64-safe select stays in the algorithm crate until proved |
| `pqcore-types` | `ParameterSet`, `Signature`, `Rbg`, `AlgId`, `Error`/`Result` | Nothing |
| `pqcore-math` | Generic modular arithmetic and NTT where the modulus root exists (`q = 12289`, `2n | q - 1`) | See below |
| `pqcore-hw-backend` | `KernelRepresentation::{Plain, Masked}` convention and software-accelerator pattern | A new `fndsa` module (Section 5.2) |

`pqcore-math`'s generic NTT and modular helpers are recorded in
`verification/ct/VARIABLE-TIME.md` as not approved for secret inputs. They may
be used for verification (public data). Key generation and signing must not
route secret polynomials through them without a constant-time review.

### Genuinely new math (not reused)

1. Complex FFT over `f64` with the split/merge layout and Falcon's LDL tree.
2. `ffSampling`: Gaussian sampling over the secret-dependent tree.
3. The Gaussian samplers (`Gaussian0`, `Gaussian1`, `Gaussian2`) and their
   integer cutoff tables.
4. NTRU key generation: solving `fG - gF = q` over `Z[x]/(x^n+1)` with
   field-norm descent and a bounded big-integer layer.
5. Falcon codecs: `modq`, `trim_i8`, and compressed signature encoding.
6. Hash-to-point and the signature norm check.

Everything else (SHAKE, secret containers, masks, error types, parameter
metadata) is reused.

## 4. Crate/module layout and typed API

### Layout while experimental

```text
crates/algos/experimental/pqcore-fndsa/
  src/
    lib.rs        markers, typed API, re-exports, Signature impl
    params.rs     FnDsaParams trait and FnDsa512 / FnDsa1024 constants
    engine.rs     keygen/sign/verify orchestration and cleanup
    fft.rs        complex FFT, split/merge, LDL tree
    sampler.rs    ffSampling and Gaussian samplers
    ntt.rs        FN-DSA-specific NTT over q = 12289
    keygen.rs     NTRU solve and key rejection
    bigint.rs     bounded signed multi-limb integers
    codec.rs      public/secret key and signature encodings
    hash.rs       hash-to-point
    kernel.rs     FnDsaKernel trait and PortableFnDsaKernel
  tests/          metadata, codec, kernel, sampler, kat, api, validation
  kani/proofs.rs  integer-only bounded harnesses
```

On promotion (FIPS 206 final and a decision to place it in the boundary) the
crate moves to `crates/algos/pqcore-fndsa`, gets module services, CASTs, and
PCTs, and only then can registry evidence be attached. Promotion is not part
of this plan.

### Markers and sizes

```rust
pub struct FnDsa512;
pub struct FnDsa1024;

impl ParameterSet for FnDsa512 {
    const ALG_ID: AlgId = AlgId::from_registry(21);
    const NAME: &'static str = "FN-DSA-512";
    const SECURITY_CATEGORY: u8 = 0;      // unasserted until FIPS 206
    const PUBLIC_KEY_BYTES: usize = 897;
    const SECRET_KEY_BYTES: usize = 1281;
}
```

`FnDsa1024` uses id 22 and 1793/2305. A `FnDsaParams: ParameterSet` trait
carries `N`, `LOGN`, `Q`, `SIGMA`, `BETA_SQUARED`, `PK_BYTES`, `SK_BYTES`,
`SIG_BYTES`, and the sampler tree depth.

### Typed API (proposed)

```rust
pub struct PublicKey<const N: usize>([u8; N]);
pub struct SignatureBytes<const N: usize>([u8; N]);

pub type FnDsa512PublicKey = PublicKey<897>;
pub type FnDsa512Signature = SignatureBytes<666>;
pub type FnDsa1024PublicKey = PublicKey<1793>;
pub type FnDsa1024Signature = SignatureBytes<1280>;

impl FnDsa512 {
    pub fn keygen_derand(
        seed: &[u8; 48],
    ) -> Result<(FnDsa512PublicKey, SecretBytes<1281>)>;

    pub fn sign(
        secret_key: &SecretBytes<1281>,
        message: &[u8],
        nonce: &[u8; 40],
        signature: &mut FnDsa512Signature,
    ) -> Result<()>;

    pub fn sign_deterministic(
        secret_key: &SecretBytes<1281>,
        message: &[u8],
        signature: &mut FnDsa512Signature,
    ) -> Result<()>;

    pub fn verify(
        public_key: &FnDsa512PublicKey,
        message: &[u8],
        signature: &FnDsa512Signature,
    ) -> Result<()>;

    pub fn validate_public_key(bytes: &[u8]) -> Result<()>;
    pub fn validate_secret_key(bytes: &[u8]) -> Result<()>;
    pub fn validate_signature(bytes: &[u8]) -> Result<()>;
}
```

Decisions:

- `keygen_derand` takes the 48-byte seed used by Falcon's NIST wrapper. If
  FIPS 206 specifies a different seed length, the draft wins and the KAT
  harness adapts.
- The 40-byte nonce is the Falcon hashing nonce, not a generic RNG output.
  `sign_deterministic` derives it exactly as the standard specifies; until
  then it is documented as an implementation-defined deterministic mode used
  only for tests.
- `SignatureBytes` is the padded fixed-length encoding. A separate
  `CompressedSignature` type may wrap the variable-length form for KAT
  interop, but variable-length secret-bearing buffers must not become the
  default API.
- `Signature::sign` receives a `context` slice only because the shared trait
  requires it. Falcon v1.2 defines no context string. Until FIPS 206 says
  otherwise, a non-empty context returns `Error::invalid_argument`, and the
  empty context is the only accepted value. This is a deliberate strictness
  choice, not a FN-DSA feature.
- Pre-hash variants exist only if FIPS 206 defines them (Falcon v1.2 defines
  none). A `PreHash` enum mirroring `pqcore-mldsa` and `pqcore-slhdsa` is
  added only after the draft names the approved functions and OIDs.
- Validation functions are strict: exact lengths, header byte matching the
  parameter set, canonical coefficient ranges, and no trailing bytes.
  Errors carry no secret bytes.

## 5. Kernel, acceleration, and hardware boundary

### 5.1 Backend-neutral kernel trait

```rust
pub trait FnDsaKernel {
    fn fft(&self, poly: &mut ComplexPoly) -> Result<()>;
    fn ifft(&self, poly: &mut ComplexPoly) -> Result<()>;
    fn poly_mul_fft(&self, out: &mut ComplexPoly, a: &ComplexPoly, b: &ComplexPoly)
        -> Result<()>;
    fn ntt(&self, poly: &mut PolyQ) -> Result<()>;
    fn inv_ntt(&self, poly: &mut PolyQ) -> Result<()>;
    fn poly_mul_ntt(&self, out: &mut PolyQ, a: &PolyQ, b: &PolyQ) -> Result<()>;
    fn add_assign(&self, out: &mut PolyQ, other: &PolyQ) -> Result<()>;
    fn sub_assign(&self, out: &mut PolyQ, other: &PolyQ) -> Result<()>;
    fn norm_squared(&self, a: &PolyQ) -> Result<u64>;
}
```

`PortableFnDsaKernel` is the scalar reference. The trait is `no_std`,
allocation-free, and infallible in the portable backend but returns `Result`
so accelerators can report typed failures (the ML-DSA/ML-KEM convention).

The Gaussian sampler is deliberately **not** a kernel operation. It is
secret-dependent, rejection-driven, and table-indexed; putting it behind a
vector backend would invite a false acceleration claim and a false
constant-time claim.

### 5.2 SIMD backend plan

A separate crate `crates/simd/pqcore-fndsa-simd`:

- `#![no_std]`, allocation-free, `#![forbid(unsafe_code)]`, no architecture
  intrinsics, no assembly.
- Lane-structured over independent butterflies inside one FFT layer or one
  NTT layer: fixed groups of 2 or 4 complex coefficients stored as separate
  real/imaginary arrays, so LLVM can auto-vectorize without data-dependent
  shuffles.
- Bit-identical contract: every coefficient must match the portable kernel
  exactly, including the `f64` bit pattern (compare `to_bits()`), not an
  epsilon. The differential test covers deterministic edge inputs,
  corpus-derived private keys, and every FFT/NTT stage.
- Floating-point identity is a real constraint: no reassociation, no fused
  multiply-add contraction, no fast-math, no libm transcendentals in the
  kernel. If a target cannot reproduce the portable bits, that target is
  reported as unsupported rather than silently allowed to differ.

Realistically vectorizable:

| Operation | Vectorizable? | Notes |
| --- | --- | --- |
| FFT/IFFT butterflies | Yes | Independent lanes; complex multiply is 4 mul + 2 add |
| Pointwise complex product | Yes | Same |
| NTT/INTT butterflies over `u16`/`u32` | Yes | Classic SIMD pattern; modular correction must stay branchless |
| Polynomial add/sub/negate | Yes | Pure elementwise |
| Squared-norm accumulation | Yes | Widening multiply and sum; final bound check is public |
| LDL tree merges | Partly | Butterfly-shaped but pointer/stack structured |
| Gaussian sampling | **No** | Rejection, secret-dependent table indices, scalar control flow |
| NTRU keygen big integers | **No** | Carry chains, variable-time division; keep scalar |
| Signature compression | Low value | Output is public and already short |

No speedup claim is made. The backend is justified only by bit-identical
differential tests and recorded Callgrind counts (Section 10).

### 5.3 Hardware accelerator boundary

Add `crates/platform/pqcore-hw-backend/src/fndsa.rs` mirroring the ML-DSA
module:

- `FnDsaOperation` names the offloaded operations (FFT forward/inverse,
  pointwise FFT multiply, NTT forward/inverse, pointwise NTT multiply,
  add/sub, norm accumulate).
- `FnDsaAccelerator::execute(operation, representation, values, operand)`
  is the datapath contract.
- `HwFnDsaKernel<A>` adapts an accelerator to `FnDsaKernel`.
- `SoftwareFnDsaAccelerator` is the bit-identical software reference used for
  differential tests.
- `KernelRepresentation::Plain` is supported. `KernelRepresentation::Masked`
  is reserved and **always rejected** with `Error::unsupported`; no masked
  datapath exists.

This is an interface only. No RTL, FPGA, ASIC, or real accelerator exists;
no speedup and no side-channel resistance is claimed without silicon and an
independent evaluation.

## 6. Constant-time analysis

### What can be constant time

- Integer NTT/INTT and pointwise multiplication with branchless reduction.
- Polynomial add/sub, norm accumulation, and the public norm-bound check.
- Hash-to-point: the message is public; the rejection count depends on the
  public hash stream. (If a future API hashes a secret, this changes.)
- Public key operations: FN-DSA verification handles only public keys,
  messages, and signatures, so it may be variable-time like ML-DSA
  verification, but should still be reviewed for memory safety.
- Fixed-length codecs when written with fixed loops and masked selects.
- Final signature comparison / acceptance decisions, if any.

### What is intentionally or unavoidably variable time

- **Gaussian sampling** (`ffSampling` + `Gaussian0/1/2`): samples depend on
  secret key material, use rejection, and compare floating-point values. The
  reference implementation aims for constant-time sampling, but that is an
  upstream design claim, not a PQCore proof.
- **Signing rejection loop**: a candidate is discarded when its squared norm
  exceeds `floor(beta^2)`. The attempt count and the accepted candidate
  depend on secrets.
- **Key generation**: NTRU solving and key rejection depend on the secret
  seed; the count is not uniform.
- **Floating-point special cases**: any branch on NaN, infinity, overflow,
  or subnormal status in `fpr` code is data-dependent unless proved
  otherwise.
- **Signature decompression**: loops run to the encoded bit length, which is
  public for a received signature, but the decoded values are attacker
  controlled and must be bounds-checked.

These must be entries in `verification/ct/VARIABLE-TIME.md` with location,
reason, and justification before code lands. The rule is the same as for
ML-DSA: a documented rejection loop is acceptable only because the standard
defines it and the accepted distribution does not depend on rejected
candidates; that argument must be written down, not assumed.

### Floating-point and FFT risks (explicit)

1. `f64` operations can lower to branches on some platforms (x87, software
   float, subnormal handling), and `divsd`/`sqrtsd` latency may be
   data-dependent on old hardware.
2. Compilers may contract `a*b+c` into FMA or reassociate under target
   features. Rust does not enable fast-math, but the disassembly must still
   be checked.
3. The LDL tree contains secret-dependent norms and sigma values. Any
   comparison or table index derived from them is a leak.
4. The Gaussian sampler converts secret values to floating point and back;
   conversions and rounding modes must be fixed and reviewed.
5. Cross-platform reproducibility is a correctness requirement: a signature
   produced on one target must verify everywhere, and the KAT must match
   bit-for-bit. A deterministic FP profile (fixed evaluation order, no libm
   in secret paths, fixed rounding mode) is part of the design, not an
   optimization.

### Proposed ctgrind taint scenarios

Scenarios avoid the known variable-time paths; a scenario that taints them
would fail by design and prove nothing.

| Scenario | Tainted input | What it checks |
| --- | --- | --- |
| `fndsa-ntt` | integer NTT coefficients | Branchless reduction, no secret index |
| `fndsa-fft` | complex FFT input coefficients | Butterflies and twiddle application only; no sampler |
| `fndsa-poly-mul-fft` | two FFT polynomials | Pointwise complex multiply |
| `fndsa-poly-mul-ntt` | two NTT polynomials | Pointwise modular multiply |
| `fndsa-codec-secret` | encoded secret-key coefficients | `trim_i8`/`modq` fixed-length encode/decode |
| `fndsa-verify-512`, `fndsa-verify-1024` | none (public data) | Memory safety under attacker inputs, not secret-taint |
| `fndsa-backend-fft`, `fndsa-backend-ntt` | kernel inputs | SIMD backend added no branch |
| `fndsa-hw-software` | kernel inputs | Hardware adapter over the software accelerator |

Not covered: full signing with a tainted key (sampler and rejection loop are
documented variable-time), key generation with a tainted seed, and any
floating-point path whose control flow is inherently secret-dependent.

### Callgrind count comparisons

Gated (must be identical Ir/Bc/Bi across secret classes): `fndsa-ntt`,
`fndsa-fft`, `fndsa-poly-mul-fft`, `fndsa-poly-mul-ntt`, `fndsa-codec`,
`fndsa-backend-fft`, `fndsa-backend-ntt`, `fndsa-hw-software`.

Recorded but not gated because variability is intentional or inputs are
public: `fndsa-sign`, `fndsa-keygen`, `fndsa-verify`.

Equal counts are dynamic evidence for the sampled inputs, not a proof.

### Multi-target disassembly review

Add `pqcore-fndsa` and `pqcore-fndsa-simd` to the `scripts/ct-disasm.sh`
filter set and to the `verification/ct-cross` corpus, then review x86_64,
aarch64, thumbv7em, and riscv32imac. Specific targets:

- x87/SSE transition or `fld`/`fstp` in FFT code;
- FMA contraction in complex butterflies;
- branches on floating-point flags (`ucomisd`/`fcmp`/`tbnz` on sign bits);
- table loads indexed by sampler output;
- integer division or remainder in codecs and big-integer keygen;
- stack spills of secret coefficients around FFT calls (zeroization).

A review record is static evidence for one commit and toolchain, not a proof.

## 7. Masking analysis

**First-order masking is not planned, and is currently implausible for the
full scheme.**

- Linear FFT layers, polynomial add/sub, and NTT are maskable in principle
  with additive shares.
- Complex multiplication of two secret-shared values needs a masked
  multiplication gadget. Over floating point, rounding is non-linear and
  depends on the secret operands; there is no established, leakage-free
  masked IEEE-754 multiplication to build on.
- The Gaussian sampler's distribution, table indices, and LDL tree depend on
  the secret key. Masking the sampler is a research problem, not a porting
  task.
- A masked implementation would require a gadget-level formal analysis plus
  empirical leakage evaluation (TVLA with fixed-vs-random inputs, millions of
  traces, multiple targets and leakage models), and ideally silicon power/EM
  measurements. None of that is in this plan.

The hardware seam reserves `KernelRepresentation::Masked` only so that a
future design has an interface. It returns `Unsupported` today. **A stub that
rejects `Masked` is not a masked implementation, must never be described as
one, and must never report a masked service indicator.**

## 8. Test plan

| Layer | Plan |
| --- | --- |
| Unit / property | FFT roundtrip and bit-exact butterfly checks; NTT vs schoolbook negacyclic convolution; codec roundtrips and rejection of non-canonical input; norm-bound edge cases; sampler table coverage; hash-to-point range |
| Official KAT | Falcon round-3 `falcon512-KAT.rsp` and `falcon1024-KAT.rsp`, all 100 records each, keygen + sign + verify, no sampling |
| ACVP | No FN-DSA corpus exists. The harness schema is designed for future `usnistgov/ACVP-Server` JSON and must fail on missing/unknown fields rather than skip. Until a corpus exists, the plan records "not available", not a pass |
| Wycheproof | No Falcon/FN-DSA vectors exist. Re-check at implementation time; import in full if upstream adds them |
| Negative / tampered | Flip each of pk/sk/sig bytes; wrong lengths; wrong header; coefficients outside the allowed range; signature just over the norm bound; non-canonical encodings; aggregate length mismatch |
| no_std / portability | riscv32imac, thumbv7em, aarch64, wasm32, s390x (big-endian) checks; FP bit-exactness must hold per target or the target is unsupported |
| Miri | Codec, params, bounded integer arithmetic, and small FFT sizes; excluded: full KATs, keygen, rejection loops |
| Valgrind | ctgrind scenarios above; `memcheck` over full KAT verification paths |
| Fuzz | `fndsa_verify` (arbitrary pk/sig/msg), `fndsa_public_key_decode`, `fndsa_signature_decode`, `fndsa_hash_to_point`, `fndsa_ntt`; bounded campaigns (e.g. 10 minutes each locally), no unbounded run |
| Stack / size | Initial goals, to be measured and then recorded: verify ≤ 16 KiB, sign with dynamic key ≤ 64 KiB, sign with expanded key ≤ 96 KiB, keygen ≤ 48 KiB; `.text` budget set after the first build. These are targets, not claims |

The KAT harness must fail on missing fields, unknown fields, duplicate
counts, truncated hex, and a record count mismatch. A roundtrip test is not
an implicit-rejection test; both are required.

## 9. Kani plan

Kani is useful only for bounded integer code. Floating-point reasoning and
full-algorithm proofs are out of scope.

| Harness | Property | Bound |
| --- | --- | --- |
| `modq_codec_roundtrips` | encode then decode returns the canonical coefficient | symbolic coefficient `< q`, small n |
| `trim_i8_roundtrips` | every supported bit width | symbolic value within the width's range |
| `comp_codec_roundtrips` | compressed s2 encode/decode | small n and bounded coefficients |
| `hash_to_point_maps_below_q` | rejection mapping output range | arbitrary candidate bytes, fixed loop |
| `norm_bound_no_overflow` | squared norm sums fit in `u64` and compare to `beta^2` | symbolic coefficients within decode bounds |
| `sampler_table_index_in_range` | table index derived from a 64-bit word stays in bounds | symbolic word |
| `ntt_mul_bounds` | modular product/add/sub stay canonical | reuse `pqcore-math` bounds |
| `bigint_add_sub_mul_bounds` | fixed-limb operations cannot overflow their buffers | symbolic limbs, fixed sizes |
| `public_key_decode_rejects_wrong_length` | no panic for any short/long input | fixed arrays |

Expected intractable: FFT correctness over `f64`, ffSampling distribution,
Gaussian sampler exactness, NTRU keygen, and any end-to-end sign/verify proof.
They are not attempted; a comment in `kani/proofs.rs` records why.

## 10. Benchmark plan

Use `verification/bench` with its Callgrind window toggle.

Deterministic (gated only as recorded counts, never wall-clock):

- `fndsa-fft-portable`, `fndsa-ifft-portable`, `fndsa-fft-simd`,
  `fndsa-ifft-simd`, `fndsa-fft-hw-software`;
- `fndsa-ntt-portable`, `fndsa-inv-ntt-portable`, `fndsa-ntt-simd`,
  `fndsa-ntt-hw-software`;
- `fndsa-poly-mul-fft-*`, `fndsa-poly-mul-ntt-*`;
- `fndsa-keygen-portable`, `fndsa-sign-portable`, `fndsa-verify-portable`
  (512 and 1024; recorded, expected to vary).

Each case reports `Ir`, `Bc`, `Bi`, and `Ir/op`. SIMD-vs-portable comparisons
must use the same input and repetition count.

Wall clock: release build, three warmup batches, at least 25 sampled batches,
median and a distribution-free 95% order-statistic interval per case. The
host is shared, so values are informational. **No wall-clock result gates
CI.** When measurements exist they are recorded in `docs/BENCHMARKS.md`; this
plan records no numbers.

## 11. Milestones, risks, and open questions

| Milestone | Exit criteria |
| --- | --- |
| M0 Scaffold | Parameter constants and size metadata tests match the registry; crate still returns typed `Unsupported`; no claims |
| M1 Verify + codecs | Public-key/signature codecs, hash-to-point, NTT and norm check; Falcon KAT verification records pass for 512/1024; negative codec tests |
| M2 Signing core | FFT, LDL tree, ffSampling, Gaussian samplers, compression; all 100 Falcon KAT records per set pass byte-for-byte; sampler test vectors pass; zeroization audit |
| M3 SIMD/backend | `FnDsaKernel`, portable kernel, `pqcore-fndsa-simd` crate; bit-identical differential tests including `f64` bit patterns; Callgrind record committed to `docs/BENCHMARKS.md` |
| M4 Hardware boundary | `pqcore_hw_backend::fndsa` with Plain support, Masked rejection test, software accelerator differential test; no hardware claim |
| M5 CT evidence | ctgrind scenarios pass (debug/release), gated Callgrind counts identical across secret classes, multi-target disassembly review recorded, `VARIABLE-TIME.md` updated with FP/sampler/rejection entries |
| M6 Docs and promotion decision | `docs/planning/FN_DSA.md` updated with measured results; `docs/TESTING.md` evidence map; decision on FIPS 206 tracking; registry unchanged unless external evidence exists |

**No claim until measured.** No acceleration, hardware, masking, or
constant-time claim is made at any milestone before the corresponding
differential test, Callgrind record, or review exists.

### Risks

1. **FIPS 206 is not public.** Encodings, seed lengths, context, pre-hash, and
   parameter names may change. Mitigation: isolate standard-specific code,
   keep the Falcon-compatible core, gate on the draft.
2. **Floating-point non-determinism.** Cross-target bit-exactness may fail.
   Mitigation: deterministic FP profile, per-target KATs, explicit unsupported
   target list.
3. **Side channels in the sampler.** This may never be provable in software.
   Mitigation: document, do not overclaim, keep the sampler out of ctgrind
   claims.
4. **Key generation complexity.** NTRU solve with home-grown big integers is
   large and slow; rejection may be rare.
5. **Stack size.** Signing temporaries are tens of KiB and the expanded key is
   ~57/123 KiB.
6. **Licensing/provenance.** Falcon reference code is MIT-licensed; KATs and
   sampler vectors must carry their provenance README when imported.

### Open questions

- Does FIPS 206 keep Falcon v1.2's `q`, `n`, encodings, and 40-byte nonce?
- Which parameter sets does FIPS 206 define, and under what names?
- Does it add context strings or pre-hash variants?
- Does it require deterministic or hedged signing, and what is the seed
  length?
- Does it permit floating point in a validated module, or require a
  fixed-point profile? (A 2026 CRYPTO paper on fixed-point Falcon exists;
  the standard's position is unknown.)
- Will ACVP or Wycheproof ever publish FN-DSA vectors?

## 12. Pinned references

```text
Falcon specification v1.2
  https://falcon-sign.info/falcon.pdf
  sha256 f887f3f9f367c664fb36639a830bf24390f19b3505abeac2e2c076fd1ad6c6f3
Falcon round-3 package
  https://falcon-sign.info/falcon-round3.zip
  sha256 d625407dbda9e5835f610aaeba1147e029988a6610e0107dfd292033138e1d47
  KAT/falcon512-KAT.rsp   sha256 dd75c946fdedef4ec46a2bee7e10c65c9126f1a839b9ced6921fd45f7354b5cd
  KAT/falcon1024-KAT.rsp  sha256 036a0bf5260573cec44977284dfef756cd1143db9961b981bd1fb55828acb20d
  KAT/falcon512-KAT.req  sha256 81ff60e3ef698751e5572f0bb7f831f069605229c220ee1cf27a92572d6ebc7e
  KAT/falcon1024-KAT.req sha256 81ff60e3ef698751e5572f0bb7f831f069605229c220ee1cf27a92572d6ebc7e
```

All hashes were computed on 2026-12-20 from the fetched files. NIST and
upstream repositories may update; a corpus is re-pinned when it changes.
