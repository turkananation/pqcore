# HQC (planned FIPS 207) implementation plan

Status: **planning only.** This document changes no code, no registry row, and
no existing document. It makes no validation, certification, security, or
side-channel claim. HQC is implemented for future FIPS 140-3 validation only
if and when that work happens; today nothing is validated.

| Field | Value |
| --- | --- |
| Algorithm | HQC (Hamming Quasi-Cyclic), KEM |
| Standard | FIPS 207; no public draft found as of 2026-12-20 |
| Registry rows | `HQC-128` (id 23), `HQC-192` (id 24), `HQC-256` (id 25), all `draft` |
| Crate today | `crates/algos/experimental/pqcore-hqc` (typed `Unsupported`) |
| Boundary | Outside `pqcore-module`; never reachable from the module |
| Specification basis | HQC specification v5.1 (2026-11-09) |
| Plan date | 2026-12-20 |

## 1. Scope and non-goals

### Scope

Plan a complete, typed HQC implementation for the three parameter sets,
following the ML-KEM/ML-DSA/SLH-DSA path: portable core, official-corpus
tests, kernel/backend split, hardware interface seam, constant-time evidence
for the parts that can be constant time, benchmarks, and documents. The first
deliverable stays in `crates/algos/experimental/` because FIPS 207 is not
final.

### Non-goals

- No approved or `approved-conditional` registry row, no module service, no
  CAVP/ACVP certificate, no CMVP submission in this plan.
- No claim that HQC is secure beyond the published QCSD analysis, and no
  independent re-derivation of the decoding failure rate.
- No masked implementation, no hardware accelerator, no speedup claim.
- No claim of constant-time decoding. The decoder is the hard case
  (Section 6).
- No guessing at FIPS 207-only encodings, key formats, or parameter renames
  before the standard is public.

### Parameter sets and byte sizes

Values are from HQC specification v5.1, Tables 4, 6, 7, 8, and 9. The
registry names are legacy; the mapping is provisional and must be revisited
when FIPS 207 names its parameter sets.

| Property | HQC-1 (`HQC-128`) | HQC-3 (`HQC-192`) | HQC-5 (`HQC-256`) |
| --- | ---: | ---: | ---: |
| NIST level | 1 | 3 | 5 |
| `n` (ambient length, prime) | 17 669 | 35 851 | 57 637 |
| `n1` (shortened RS length) | 46 | 56 | 90 |
| `n2` (dRM length in bytes) | 48 | 80 | 80 |
| `n'2` (dRM length in bits) | 384 | 640 | 640 |
| `n1 * n'2` (code length, bits) | 17 664 | 35 840 | 57 600 |
| Truncated bits `ell = n - n1*n'2` | 5 | 11 | 37 |
| `k` (message bits) | 128 | 192 | 256 |
| `k/8` (message bytes) | 16 | 24 | 32 |
| `omega` (weight of `x`, `y`) | 67 | 101 | 132 |
| `omega_r = omega_e` | 76 | 114 | 150 |
| Reed-Muller `[n3,k3,d3]` | [128,8,64] | [128,8,64] | [128,8,64] |
| RM multiplicity | 3 | 5 | 5 |
| RS `[n1,k1,d1]`, `t1` | [46,16,31], 15 | [56,24,33], 16 | [90,32,59], 29 |
| Base RS `[255, k, d]` | [255,225,31] | [255,223,33] | [255,197,59] |
| Decoding failure rate (claimed) | `< 2^-127` | `< 2^-192` | `< 2^-256` |
| Encapsulation key bytes | 2 241 | 4 514 | 7 237 |
| Decapsulation key bytes (seed format) | 32 | 32 | 32 |
| Ciphertext bytes | 4 433 | 8 978 | 14 421 |
| Shared secret bytes | 32 | 32 | 32 |
| Seed / salt / key bytes | 32 / 16 / 32 | 32 / 16 / 32 | 32 / 16 / 32 |

Notes:

- `ek = seed (32) || s`, where `s` is `ceil(n/8)` bytes of the public vector.
- `ct = u (ceil(n/8)) || v (n1*n2) || salt (16)`.
- HQC v5.1 changed the default decapsulation key to the compressed
  `dkKEM = seedKEM` (32 bytes). An expanded key is an implementation cache,
  not the standard encoding. Decapsulation from the seed re-runs
  `HQC-PKE.Keygen`, which is expensive; caching is allowed but the cache is
  secret and must be zeroized.
- The DFR values are the HQC team's analysis, not PQCore's; this repository
  will not claim them independently.
- The v5.1 parameter update increased weights by one (`omega` for all sets,
  `omega_r` for HQC-1/HQC-5) relative to v5.0. Anyone importing KATs must
  match the spec version exactly.

### Registry status

`registry/algorithms.toml` rows 23-25 record `standard = "FIPS 207
(planned)"`, `security_category = 0` (not asserted), `approval = "draft"`,
empty evidence, and no CAVP certificate. The rows stay `draft` until the
standard is final and real external evidence exists. The `HQC-128/192/256`
names versus the specification's `HQC-1/3/5` names are registry data; changing
them is outside this planning task.

### Standards status (researched 2026-12-20)

- NIST's PQC project page states HQC was selected and standardization is
  underway: <https://csrc.nist.gov/projects/post-quantum-cryptography>.
  `PQCORE_SCAFFOLD.md` records that HQC was selected in March 2025.
- There is no public FIPS 207 page at
  <https://csrc.nist.gov/pubs/fips/207> (HTTP 404 on 2026-12-20). The same
  URL pattern returns 200 for FIPS 203, 204, and 205, so the 404 is evidence
  of absence, not a broken check.
- **Unverified:** the final FIPS 207 parameter names, key formats, decoder
  requirements, and any changes from specification v5.1. The plan isolates
  those decisions (Section 4).

## 2. Authoritative sources and corpora

Every corpus is consumed in full by the harness; no record is sampled. A
corpus may only be checked in under `testdata/hqc/` with a `README.md`
recording origin, license, SHA-256 of every file, field format, and the
consuming harness.

| Source | URL | Pin / status |
| --- | --- | --- |
| HQC specification v5.1 | <https://pqc-hqc.org/doc/hqc_specifications_v5.1.pdf> | SHA-256 `45be0bc16b6a44836a5f6d9f7bafbaf39e368d0bceac6aa1fea64d1320471b2f` (fetched 2026-12-20) |
| HQC project page | <https://pqc-hqc.org/> | Verified 2026-12-20 |
| NIST submission archives | <https://pqc-hqc.org/doc/archive_submissions.zip> | Not fetched; linked from the project page |
| Official implementation | <https://gitlab.com/pqc-hqc/hqc> | Public-domain license; main branch checked 2026-12-20 |
| HQC-1 KAT | `kats/ref/hqc-1/PQCkemKAT_32.rsp` | 100 records; SHA-256 `c3f6ce304a00685e3aa356ef7cd81dbb35d985a1ff7123610bed9582e3638c1e` |
| HQC-3 KAT | `kats/ref/hqc-3/PQCkemKAT_32.rsp` | 100 records; SHA-256 `7dcb2b670d1e108c0d7dc0c88b466c63c121de5ac4f96fd2e868c7040065a4ff` |
| HQC-5 KAT | `kats/ref/hqc-5/PQCkemKAT_32.rsp` | 100 records; SHA-256 `e5066df4ec3dbe012d60a4a66ce5e0c2f1996d11af8a8eb66333f15b51095edb` |
| Intermediate-value oracle | `kats/ref/hqc-{1,3,5}/intermediates_values` | In the repository; pin on import |
| AVX2 KATs | `kats/x86_64/avx256` | In the repository; pin on import |
| NIST ACVP corpus | <https://github.com/usnistgov/ACVP-Server> | **None for HQC.** `gen-val/json-files` has no HQC directory (recursive tree checked 2026-12-20) |
| ACVP protocol draft | <https://github.com/usnistgov/ACVP> | **None for HQC** in `src/` (checked 2026-12-20) |
| Wycheproof | <https://github.com/C2SP/wycheproof> | **None for HQC** in `testvectors_v1` (recursive tree checked 2026-12-20) |
| PQClean HQC | <https://github.com/PQClean/PQClean/tree/master/crypto_kem/hqc-128> (also `hqc-192`, `hqc-256`) | Paths verified; **version risk**: PQClean may lag v5.1 |

The KAT `.rsp` records use the NIST KEM KAT fields (`count`, `seed`, `pk`,
`sk`, `ct`, `ss`). The GitLab KAT files are generated from the reference build
and are pinned above as of the `main` branch on 2026-12-20; a branch update
invalidates the pin and requires re-import.

## 3. Reuse boundaries

| PQCore component | Reused for HQC | New work |
| --- | --- | --- |
| `pqcore-hash` | SHAKE256 (XOF), SHA3-512 (`G`, `I`), SHA3-256 (`H`, `J`) | HQC domain-separator wrappers |
| `pqcore-secret` | `SecretBytes<32>`, zeroization helpers, expanded-key `Drop` | Expanded key container with explicit zeroization |
| `pqcore-ct` | masks, selects, `eq_bytes`, optimization barriers | Constant-time decoder primitives (masked argmax, branchless field ops) |
| `pqcore-types` | `ParameterSet`, `Kem`, `Rbg`, `AlgId`, `Error`/`Result` | Nothing |
| `pqcore-math` | Not required for the core | GF(2) polynomial and GF(2^8) arithmetic live in the HQC crate |

`pqcore-math` is modular-integer oriented; HQC is binary-code oriented, so
forcing it into `pqcore-math` would be a poor fit. If a generic bit-matrix or
GF helper is later shared with another code-based algorithm, it can move.

### Genuinely new math (not reused)

1. Cyclic polynomial multiplication over `GF(2)[x]/(x^n - 1)` with
   Toom-Cook/Karatsuba.
2. `GF(2^8)` arithmetic with the v5.1 polynomial
   `x^8 + x^4 + x^3 + x + 1`, without secret-indexed tables.
3. Shortened Reed-Solomon encoding and decoding (syndromes, error-locator
   polynomial, error positions, error values).
4. First-order Reed-Muller encoding and duplicated Hadamard decoding with a
   deterministic peak rule.
5. Fixed-weight vector sampling (`SampleVect`, `SampleFixedWeightVect` with
   rejection), driven by SHAKE256.
6. The concatenated codec and HQC-PKE/HQC-KEM constructions, including the
   salted FO transform with implicit rejection.

## 4. Crate/module layout and typed API

### Layout while experimental

```text
crates/algos/experimental/pqcore-hqc/
  src/
    lib.rs        markers, typed API, re-exports, Kem impl
    params.rs     HqcParams trait and Hqc128 / Hqc192 / Hqc256 constants
    engine.rs     orchestration, key expansion cache, cleanup
    poly.rs       GF(2) vectors, xor, rotate, truncate
    mul.rs        Karatsuba / Toom-Cook multiplication
    sampling.rs   SampleVect and SampleFixedWeightVect
    code/
      mod.rs      concatenated encode/decode
      rm.rs       Reed-Muller encode, duplicated Hadamard decode
      rs.rs       shortened Reed-Solomon encode/decode
      gf256.rs    field arithmetic (constant-time where required)
    pke.rs        HQC-PKE keygen/encrypt/decrypt
    kem.rs        HQC-KEM keygen/encaps/decaps
    kernel.rs     HqcKernel trait and PortableHqcKernel
  tests/          metadata, poly, sampling, code, kem, validation, kat
  kani/proofs.rs  bounded harnesses
```

On promotion (FIPS 207 final and a decision to place it in the boundary) the
crate moves to `crates/algos/pqcore-hqc`, gets module services, CASTs, and
PCTs, and only then can registry evidence be attached. Promotion is not part
of this plan.

### Markers and sizes

```rust
pub struct Hqc128;   // registry id 23, spec name HQC-1
pub struct Hqc192;   // registry id 24, spec name HQC-3
pub struct Hqc256;   // registry id 25, spec name HQC-5

impl ParameterSet for Hqc128 {
    const ALG_ID: AlgId = AlgId::from_registry(23);
    const NAME: &'static str = "HQC-128";
    const SECURITY_CATEGORY: u8 = 0;      // unasserted until FIPS 207
    const PUBLIC_KEY_BYTES: usize = 2241;
    const SECRET_KEY_BYTES: usize = 32;
}
```

An `HqcParams: ParameterSet` trait carries `N`, `N1`, `N2`, `K`, `OMEGA`,
`OMEGA_R`, `OMEGA_E`, `ELL`, `PK_BYTES`, `CT_BYTES`, and the code parameters.
Parameter-set marker names should keep the registry names for `AlgId`
consistency and document the `HQC-1/3/5` mapping in one place.

### Typed API (proposed)

```rust
pub struct EncapsulationKey<const N: usize>([u8; N]);
pub struct Ciphertext<const N: usize>([u8; N]);

pub type Hqc128EncapsulationKey = EncapsulationKey<2241>;
pub type Hqc128Ciphertext = Ciphertext<4433>;

impl Hqc128 {
    pub fn keygen_derand(
        seed: &[u8; 32],
    ) -> Result<(Hqc128EncapsulationKey, SecretBytes<32>)>;

    pub fn encaps_derand(
        ek: &Hqc128EncapsulationKey,
        message: &[u8; 16],
        salt: &[u8; 16],
    ) -> Result<(Hqc128Ciphertext, SecretBytes<32>)>;

    pub fn decaps(
        dk: &SecretBytes<32>,
        ciphertext: &Hqc128Ciphertext,
    ) -> Result<SecretBytes<32>>;

    pub fn validate_encapsulation_key(bytes: &[u8]) -> Result<()>;
    pub fn validate_ciphertext(bytes: &[u8]) -> Result<()>;
    pub fn pairwise_check(
        ek: &Hqc128EncapsulationKey,
        dk: &SecretBytes<32>,
        rbg: &mut impl Rbg,
    ) -> Result<()>;
}
```

Decisions:

- `keygen_derand` takes the 32-byte `seedKEM`. The PKE seed is derived as
  `seedPKE = SHAKE256(seedKEM || k/8)` per the specification.
- `encaps_derand` takes `m` (`k/8` bytes) and the 16-byte `salt`, because
  `(K, theta) = G(H(ek) || m || salt)`; both are inputs to the deterministic
  computation. The `Kem::encaps` implementation draws them from `Rbg`.
- `decaps` never returns an authentication error for a well-formed
  ciphertext: decoding failure or re-encryption mismatch selects the
  rejection key `K_bar = J(H(ek) || sigma || cKEM)` branchlessly. Errors are
  reserved for malformed lengths and internal failures.
- The canonical decapsulation key type is `SecretBytes<32>` (the standard
  seed format). An internal `ExpandedKey` caches `(ekPKE, dkPKE, sigma)` for
  performance; it is not a public encoding, implements `Drop` zeroization,
  and must produce exactly the same outputs as the seed path (tested).
- Validation is length-based for `ek` and ciphertext, plus any canonical
  padding rule FIPS 207 defines. HQC's `s`, `u`, and `v` are arbitrary bit
  strings; inventing extra rejection rules would be non-conformant.
- There is no pre-hash/context variant for a KEM. HQC's domain separators are
  internal to `G`, `H`, `I`, and `J`.

## 5. Kernel, acceleration, and hardware boundary

### 5.1 Backend-neutral kernel trait

```rust
pub trait HqcKernel {
    fn mul(&self, out: &mut [u8], a: &[u8], b: &[u8]) -> Result<()>;
    fn mul_truncate(&self, out: &mut [u8], a: &[u8], b: &[u8], bits: usize)
        -> Result<()>;
    fn xor_assign(&self, out: &mut [u8], other: &[u8]) -> Result<()>;
    fn rotate(&self, out: &mut [u8], input: &[u8], amount: usize) -> Result<()>;
    fn hadamard(&self, values: &mut [i16; 128]) -> Result<()>;
    fn rm_expand_sum(&self, word: &[u8], sums: &mut [i16; 128]) -> Result<()>;
    fn rs_syndromes(&self, received: &[u8], syndromes: &mut [u8]) -> Result<()>;
}
```

`PortableHqcKernel` is the scalar reference. The trait is `no_std`,
allocation-free, and returns `Result` so accelerators can report typed
failures. The fixed-weight sampler, Reed-Solomon error locator, error-position
search, and `FindPeaks` are **not** kernel operations: they are rejection or
secret-branch driven and must not be hidden behind a vector interface.

### 5.2 SIMD backend plan

A separate crate `crates/simd/pqcore-hqc-simd`:

- `#![no_std]`, allocation-free, `#![forbid(unsafe_code)]`, no architecture
  intrinsics, no assembly.
- Multi-buffer / word-level structure: 64-bit words for polynomial
  operations, fixed lanes for the Hadamard butterflies and RM bit sums.
- Bit-identical contract: every output byte (and every `i16` intermediate
  where exposed) matches the portable kernel exactly, checked by
  `tests/differential.rs` over deterministic edge inputs, corpus-derived
  vectors, and every parameter set.
- No reassociation that changes modular or field results.

Realistically vectorizable:

| Operation | Vectorizable? | Notes |
| --- | --- | --- |
| Cyclic polynomial multiply | Yes | XOR/shift word blocks; Karatsuba combine is XOR-heavy |
| Truncated multiply | Yes | Same with a fixed final mask |
| XOR / rotate / truncate | Yes | Pure word operations |
| Hadamard transform | Yes | Fixed 7-stage butterfly over 128 `i16` values |
| RM ExpandAndSum | Yes | Bit extraction plus lane adds |
| RS syndromes | Yes, if table-free | Bitsliced GF(2^8) across 64 symbols; table lookups are not constant time |
| RS error locator / positions | **No** | Serial, secret-dependent degree and positions |
| `FindPeaks` | Not as a kernel | Argmax has secret-dependent index selection; keep scalar and masked until proved |
| Fixed-weight sampler | **No** | Rejection loop on secret XOF output |
| Hashing | Already `pqcore-hash` | HQC's hashing is sequential; batching unrelated operations is not applicable |

No speedup claim is made. The backend is justified only by bit-identical
differential tests and recorded Callgrind counts (Section 10).

### 5.3 Hardware accelerator boundary

Add `crates/platform/pqcore-hw-backend/src/hqc.rs` mirroring the ML-DSA
module:

- `HqcOperation` names the offloaded operations (multiply, truncated
  multiply, XOR, rotate, Hadamard, RM expand-and-sum, RS syndromes).
- `HqcAccelerator::execute(operation, representation, values: &mut [u64],
  operand: &[u64])` is the datapath contract. Byte strings are packed
  little-endian into words by the adapter with fixed loops; the packing is
  specified and tested.
- `HwHqcKernel<A>` adapts an accelerator to `HqcKernel`.
- `SoftwareHqcAccelerator` is the bit-identical software reference used for
  differential tests.
- `KernelRepresentation::Plain` is supported. `KernelRepresentation::Masked`
  is reserved and **always rejected** with `Error::unsupported`; no masked
  datapath exists.

This is an interface only. No RTL, FPGA, ASIC, or real accelerator exists; no
speedup and no side-channel resistance is claimed without silicon and an
independent evaluation.

## 6. Constant-time analysis

The HQC implementation's own README states a scope of timing-attack
resistance only and says other side channels are not considered. That is an
upstream scope statement, not evidence that every path is constant time.

### What can be constant time

- Polynomial multiplication, XOR, rotation, truncation: the operation
  schedule is independent of data.
- Encoding (`RS.Encode`, `dRM.Encode`): fixed loops over fixed lengths.
- Hadamard transform and RM `ExpandAndSum`: fixed loops.
- RS syndromes if `GF(2^8)` multiplication is arithmetic or bitsliced and no
  table is indexed by a secret.
- The final re-encryption comparison and the implicit-rejection select:
  `eq_bytes` plus a mask select over two 32-byte keys.
- Key/ciphertext length validation (public metadata).

### What is intentionally or unavoidably variable time

- **Fixed-weight sampling** (`SampleFixedWeightVect$`): rejection on secret
  XOF output; the count depends on the secret seed.
- **`dRM.Decode.FindPeaks`**: if written with ordinary comparisons, the
  chosen index depends on the received word, which depends on the error.
  A branchless masked argmax is possible but must be proved and counted.
- **`RS.Decode`**: Berlekamp-Massey-style error-locator computation has a
  secret-dependent degree; error-position search iterates over secret-derived
  positions; error correction uses field inversions on secret values.
- **Decapsulation** includes the decoder, so unless every decoder stage is
  branchless, decapsulation timing varies with the error pattern and thus
  with the secret key and ciphertext. The re-encryption check itself must
  still be constant time.
- **Key generation** includes fixed-weight sampling.

Each must be an entry in `verification/ct/VARIABLE-TIME.md` with location,
reason, and justification before code lands. A variable decoder is acceptable
only if the leak is documented and argued not to reveal the key beyond the
error weight; that argument is not assumed here.

### Decoder and rejection risks (explicit)

1. Secret-indexed GF(2^8) log/exp tables are a cache-timing leak. The plan
   requires arithmetic or bitsliced multiplication in any secret path.
2. Early exit on the number of errors found leaks the error weight.
3. `FindPeaks` ties and magnitudes depend on the error; the tie-break must be
   deterministic and ideally branchless.
4. Field inversion is often an exponentiation loop whose length or memory
   access depends on the input; it must be a fixed chain or a masked select.
5. The rejection sampler's loop count is secret; document it, or design a
   constant-time sampler with a fixed XOF budget and masked acceptance.
6. Implicit rejection must not branch: compute both candidate keys and
   select with a mask derived from `eq_bytes`.

### Proposed ctgrind taint scenarios

Scenarios avoid known variable-time paths.

| Scenario | Tainted input | What it checks |
| --- | --- | --- |
| `hqc-poly-mul` | polynomial coefficients | Multiplication schedule |
| `hqc-poly-mul-truncate` | polynomial coefficients | Final truncation mask |
| `hqc-hadamard` | `bit_sums` | Fixed butterfly stages |
| `hqc-rm-expand-sum` | duplicated word | Bit extraction and sums |
| `hqc-rs-syndromes` | received word | Only if GF arithmetic is table-free |
| `hqc-encode` | message | RS/RM encoding |
| `hqc-implicit-rejection` | two candidate keys + comparison | Mask select, no branch on equality |
| `hqc-backend-mul` | kernel inputs | SIMD backend added no branch |
| `hqc-hw-software` | kernel inputs | Hardware adapter over software accelerator |
| `hqc-decaps-valid` | secret key seed | Only after a fully branchless decoder exists |

Not covered until the decoder is branchless: full decapsulation, key
generation, and encapsulation (sampler rejection).

### Callgrind count comparisons

Gated (must be identical Ir/Bc/Bi across secret classes): `hqc-poly-mul`,
`hqc-poly-mul-truncate`, `hqc-hadamard`, `hqc-rm-expand-sum`, `hqc-encode`,
`hqc-implicit-rejection`, `hqc-backend-mul`, `hqc-hw-software`, and
`hqc-rs-syndromes` if table-free.

Recorded but not gated because variability is intentional or inputs are
public: `hqc-keygen`, `hqc-encaps`, `hqc-decaps` (decoder), `hqc-decaps-invalid`.

Equal counts are dynamic evidence for the sampled inputs, not a proof.

### Multi-target disassembly review

Add `pqcore-hqc` and `pqcore-hqc-simd` to the `scripts/ct-disasm.sh` filter
set and to the `verification/ct-cross` corpus, then review x86_64, aarch64,
thumbv7em, and riscv32imac. Specific targets:

- byte/word loads indexed by a decoded error position;
- log/exp table loads in GF(2^8) code;
- branches in Berlekamp-Massey, position search, and `FindPeaks`;
- division or exponentiation loops in field inversion;
- loop bounds derived from the received word rather than `n`;
- vector shuffles whose lane pattern depends on data.

A review record is static evidence for one commit and toolchain, not a proof.

## 7. Masking analysis

**First-order masking is plausible only for the linear layers, and is not
planned until the unmasked constant-time core exists.**

- XOR, rotation, truncation, Hadamard butterflies, and RM sums are linear
  over GF(2) and mask trivially with Boolean shares.
- Polynomial multiplication over GF(2) is a circuit of AND and XOR gates.
  A masked version needs a masked-AND gadget (ISW/HPC2) with fresh
  randomness; that is well understood but expensive.
- GF(2^8) multiplication and inversion need masked field gadgets; the
  decoder's argmax, error-locator, and position search need masked
  comparisons and masked memory access.
- The fixed-weight sampler's rejection loop must be masked or replaced with
  a constant-time masked sampler; otherwise it leaks through control flow.
- Leakage evaluation would require gadget-level formal verification, TVLA
  with fixed-vs-random inputs and millions of traces, and eventually
  silicon power/EM measurements. None of that is in this plan.

The hardware seam reserves `KernelRepresentation::Masked` only so a future
design has an interface. It returns `Unsupported` today. **A stub that
rejects `Masked` is not a masked implementation, must never be described as
one, and must never report a masked service indicator.**

## 8. Test plan

| Layer | Plan |
| --- | --- |
| Unit / property | Poly multiply vs schoolbook for small `n`; rotation involution; truncation; RM encode/decode; Hadamard self-inverse up to scale; RS encode/decode with up to `t1` errors; sampler support weight; ciphertext roundtrip |
| Official KAT | `kats/ref/hqc-{1,3,5}/PQCkemKAT_32.rsp`, all 100 records each, keygen + encaps + decaps, no sampling |
| Intermediate oracle | `kats/ref/hqc-*/intermediates_values` for sampling, multiplication, and decoder stages, pinned when imported |
| ACVP | No HQC corpus exists. The harness schema is designed for future `usnistgov/ACVP-Server` JSON and must fail on missing/unknown fields rather than skip. Until then the plan records "not available", not a pass |
| Wycheproof | No HQC vectors exist. Re-check at implementation time; import in full if upstream adds them |
| Negative / tampered | Flip each byte of `ek`/`ct`; wrong lengths; wrong seed length; corrupted `u`, `v`, and salt; decoder input beyond `Delta` errors; valid vs rejection-key output must differ; implicit rejection must never return the valid key for a tampered ciphertext |
| no_std / portability | riscv32imac, thumbv7em, aarch64, wasm32, s390x (HQC is byte-oriented, so endianness should not matter, and the test must confirm it) |
| Miri | Poly arithmetic, codec, params, and small decoder cases; excluded: full KATs, sampler rejection, full `n` decoder |
| Valgrind | ctgrind scenarios above; `memcheck` over full KAT decapsulation paths |
| Fuzz | `hqc_decaps` (arbitrary ciphertext with fixed seed), `hqc_encaps` (arbitrary `ek`), `hqc_ciphertext_parse`, `hqc_rm_decode`, `hqc_rs_decode`, `hqc_poly_mul`; bounded campaigns (e.g. 10 minutes each locally), no unbounded run |
| Stack / size | Initial goals, to be measured and then recorded: HQC-5 keygen ≤ 96 KiB, encaps ≤ 64 KiB, decaps ≤ 96 KiB; `.text` budget set after the first build. These are targets, not claims |

The KAT harness must fail on missing fields, unknown fields, duplicate
counts, truncated hex, and a record count mismatch.

## 9. Kani plan

| Harness | Property | Bound |
| --- | --- | --- |
| `poly_mul_small_matches_schoolbook` | Karatsuba equals the schoolbook cyclic product | `n = 8` or 16, symbolic bytes |
| `rotate_is_involution` | rotate by `r` then `n-r` restores the input | symbolic word, small `n` |
| `truncate_bounds` | truncated output has zero high bits | symbolic word |
| `rm_encode_decode_roundtrips` | RM(1,7) encode then Hadamard decode returns the message | symbolic 8-bit message, fixed 128-bit loop |
| `hadamard_is_self_inverse_up_to_scale` | two transforms equal `128 * input` | symbolic `[i16; 128]` may be too large; start with 8 elements |
| `find_peaks_index_in_range` | any output index is `< 128` and tie-break is deterministic | symbolic coefficients, bounded magnitude |
| `sample_fixed_weight_exact_weight` | output has exactly `omega` set bits | small `n` and `omega` |
| `rs_encode_decode_corrects_t_errors` | message recovered for at most `t` symbolic error positions | small RS over a small field first, then bounded HQC-1 |
| `length_validation_never_panics` | arbitrary input lengths return typed errors | fixed arrays |

Expected intractable: the full duplicated-RM/RS decoder over `n`, the
rejection-loop distribution and termination, DFR claims, and any end-to-end
KEM proof. They are not attempted; `kani/proofs.rs` records why.

## 10. Benchmark plan

Use `verification/bench` with its Callgrind window toggle.

Deterministic (recorded counts, never wall-clock gating):

- `hqc-kernel-mul-portable`, `hqc-kernel-mul-simd`,
  `hqc-kernel-mul-hw-software` for all three parameter sets;
- `hqc-kernel-mul-truncate-*`;
- `hqc-kernel-hadamard-*`, `hqc-kernel-rm-expand-sum-*`,
  `hqc-kernel-rs-syndromes-*`;
- `hqc-keygen-portable`, `hqc-encaps-portable`, `hqc-decaps-portable`
  (recorded; expected to vary because of sampling and decoding).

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
| M1 Core arithmetic | GF(2) poly ops, multiplication, GF(2^8), RS/RM codecs, Hadamard decoder; property tests and Kani small-instance proofs pass |
| M2 KEM | Sampling, PKE, KEM, implicit rejection, expanded-key cache; all 100 KAT records per set pass byte-for-byte; negative and tamper tests |
| M3 SIMD/backend | `HqcKernel`, portable kernel, `pqcore-hqc-simd` crate; bit-identical differential tests; Callgrind record committed to `docs/BENCHMARKS.md` |
| M4 Hardware boundary | `pqcore_hw_backend::hqc` with Plain support, Masked rejection test, software accelerator differential test; no hardware claim |
| M5 CT evidence | ctgrind scenarios pass (debug/release), gated Callgrind counts identical across secret classes, decoder variable-time entries documented, multi-target disassembly review recorded |
| M6 Docs and promotion decision | `docs/planning/HQC.md` updated with measured results; `docs/TESTING.md` evidence map; FIPS 207 tracking decision; registry unchanged unless external evidence exists |

**No claim until measured.** No acceleration, hardware, masking, or
constant-time claim is made at any milestone before the corresponding
differential test, Callgrind record, or review exists.

### Risks

1. **Specification churn.** HQC changed from v4.3 to v5.0 (2025) to v5.1
   (2026), including weights, dk format, FO transform, and the field
   polynomial. Mitigation: pin the spec and KATs, isolate version-specific
   constants, re-import on change.
2. **FIPS 207 is not public.** Names, encodings, and decoder requirements may
   change. Mitigation: keep the spec layer thin and gated.
3. **Decoder side channels.** The RMRS decoder is the hardest CT problem;
   it may remain variable-time. Mitigation: document, do not gate a claim,
   keep the decoder out of ctgrind until branchless.
4. **DFR dependence.** Correctness relies on the HQC team's DFR analysis;
   PQCore cannot independently confirm it.
5. **Memory and runtime.** HQC-5 operates on 7 205-byte vectors and a
   57 600-bit code; stack and instruction counts are large.
6. **Compressed dk cost.** Decaps from a 32-byte seed re-expands the key;
   caching must be zeroized and output-identical.
7. **PQClean version lag.** An independent implementation may not match
   v5.1; it is an oracle only after version verification.

### Open questions

- What names and parameter sets will FIPS 207 define, and does the registry
  mapping `HQC-128/192/256` to `HQC-1/3/5` survive?
- Will FIPS 207 keep the 32-byte compressed decapsulation key as the only
  format?
- Does FIPS 207 require a constant-time decoder, or does it accept the
  best-effort decoder's variable behavior?
- Will ACVP or Wycheproof publish HQC vectors?
- Is the v5.1 DFR analysis accepted by NIST, or will parameters change again?
- Does HQC's final KEM keep the salted `FO_m(salt)` transform exactly as
  v5.1 specifies?

## 12. Pinned references

```text
HQC specification v5.1 (2026-11-09)
  https://pqc-hqc.org/doc/hqc_specifications_v5.1.pdf
  sha256 45be0bc16b6a44836a5f6d9f7bafbaf39e368d0bceac6aa1fea64d1320471b2f
HQC KATs (gitlab.com/pqc-hqc/hqc, main branch, 2026-12-20)
  kats/ref/hqc-1/PQCkemKAT_32.rsp sha256 c3f6ce304a00685e3aa356ef7cd81dbb35d985a1ff7123610bed9582e3638c1e
  kats/ref/hqc-3/PQCkemKAT_32.rsp sha256 7dcb2b670d1e108c0d7dc0c88b466c63c121de5ac4f96fd2e868c7040065a4ff
  kats/ref/hqc-5/PQCkemKAT_32.rsp sha256 e5066df4ec3dbe012d60a4a66ce5e0c2f1996d11af8a8eb66333f15b51095edb
```

All hashes were computed on 2026-12-20 from the fetched files. Upstream
repositories may update; a corpus is re-pinned when it changes.
