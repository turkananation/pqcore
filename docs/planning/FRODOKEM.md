# FrodoKEM (non-approved) implementation plan

Status: **planning only.** This document changes no code, no registry row, and
no existing document. It makes no validation, certification, security, or
side-channel claim. FrodoKEM is **not a NIST-approved algorithm** and is
explicitly outside the PQCore FIPS 140-3 approved boundary; nothing here is
validated, certified, or approved, and no module service may imply FIPS
approval.

| Field | Value |
| --- | --- |
| Algorithm | FrodoKEM / eFrodoKEM, KEM (learning with errors) |
| Standard | ISO/IEC 18033-2:2006/Amd 2:2026 (ISO, **not FIPS**); IRTF CFRG `draft-longa-cfrg-frodokem-04`; NIST round 3 alternate, not selected |
| Approval | **Non-approved** by NIST; no FIPS standard names FrodoKEM |
| Registry rows | None present at plan time; planning target `FrodoKEM-640`, `FrodoKEM-976`, `FrodoKEM-1344`, all `draft` |
| Crate today | None; planned `crates/algos/pqcore-frodokem` (outside the approved boundary) |
| Boundary | Outside `pqcore-module`; no approved service; any future service indicator must be `NonApproved` |
| Specification basis | `draft-longa-cfrg-frodokem-04` (2026-12-05) and ISO/IEC 18033-2:2006/Amd 2:2026 |
| Plan date | 2026-12-20 |

## 1. Scope and non-goals

### Scope

Plan a complete, typed FrodoKEM implementation for the three security levels
and both variants (standard FrodoKEM and ephemeral eFrodoKEM), each with the
AES and SHAKE public-matrix generators, following the ML-KEM path: portable
core, official-corpus tests, kernel/backend split, hardware interface seam,
constant-time evidence, benchmarks, and documents. Unlike FN-DSA and HQC, the
crate is planned at `crates/algos/pqcore-frodokem` rather than under
`experimental/`, because FrodoKEM has a final external (ISO) standard. That
placement is not approval (see "FIPS boundary placement" below).

### Non-goals

- No approved or `approved-conditional` registry row, no module service, no
  CAVP/ACVP certificate, and no CMVP submission. FrodoKEM has no FIPS standard
  to validate against.
- No claim that FrodoKEM is secure beyond the published LWE analysis, and no
  independent re-derivation of the decryption-failure probability.
- No masked implementation, no hardware accelerator, no speedup claim.
- No claim of constant-time behavior. The plan argues that most of FrodoKEM
  is naturally constant time, but nothing is claimed before it is measured
  (Section 6).
- No new AES or SHAKE implementation hidden in the FrodoKEM crate without a
  reuse decision: `pqcore-hash` owns hashing, and it has no AES today
  (Section 3).
- No ISO text interpretation beyond the freely available I-D; the ISO
  amendment is paywalled and was not fetched (Section 2).

### FIPS boundary placement

FrodoKEM is not approved by NIST. It was a NIST round 3 alternate candidate
and was not selected for standardization (frodokem.org; NIST announcement
2022-07-05), and no FIPS standard names it. ISO/IEC 18033-2:2006/Amd 2:2026 is
a real standard, but it is not a FIPS standard and does not make FrodoKEM an
approved algorithm under FIPS 140-3.

The crate is planned at `crates/algos/pqcore-frodokem`, not under
`crates/algos/experimental/`, because a final external standard exists. That
placement is **not** approval and does not move the algorithm into the
cryptographic boundary:

- It is outside the `pqcore-module` boundary and unreachable from approved
  services (PQC-FIPS-007, PQC-ALG-009). No module service may expose it.
- `registry/algorithms.toml` rows stay `draft`. The truthful values are
  `draft` (planning) or `non-approved`; `approved` and `approved-conditional`
  are never permitted for FrodoKEM in this plan, and `security_category`
  stays `0` (not asserted) until the project makes an explicit decision.
- Crate docs and any FFI description say **non-approved** and never "FIPS
  approved" or "FIPS ready". A FIPS 140-3 module may include a non-approved
  algorithm only as a non-approved service with a `NonApproved` indicator;
  the algorithm itself is never validated.
- If a non-approved development service is ever added, its indicator must
  report `NonApproved` and its documentation must state that FrodoKEM is not
  a FIPS algorithm.

### Parameter sets and byte sizes

Values are from `draft-longa-cfrg-frodokem-04`, Tables 1-6. The parameter
values match the round-3 specification; its Table 5 has the pre-salt
ciphertext sizes (9 720 / 15 744 / 21 632). AES and SHAKE variants share every
size; only the generation of matrix A differs.

| Property | FrodoKEM-640 | FrodoKEM-976 | FrodoKEM-1344 |
| --- | ---: | ---: | ---: |
| `D` (bit length of `q`) | 15 | 16 | 16 |
| `q` | 32 768 | 65 536 | 65 536 |
| `n` (matrix dimension) | 640 | 976 | 1344 |
| `nHat` (matrix dimension) | 8 | 8 | 8 |
| `B` (message bits per entry) | 2 | 3 | 4 |
| `d` (noise support bound) | 12 | 10 | 6 |
| `sigma` (rounded Gaussian) | 2.8 | 2.3 | 1.4 |
| `lenA` (seed A) | 128 bits / 16 B | 128 bits / 16 B | 128 bits / 16 B |
| `lensec` (security bits) | 128 | 192 | 256 |
| SHAKE used for hashing | SHAKE128 | SHAKE256 | SHAKE256 |
| NIST level targeted | 1 | 3 | 5 |
| Renyi order / divergence | 200 / `0.324e-4` | 500 / `0.140e-4` | 1000 / `0.264e-4` |

Variant parameters (Table 2 and Table 3). Standard FrodoKEM doubles `lenSE`
and adds a salt; eFrodoKEM keeps the round-3 behavior:

| Variant | `lenSE` | `lensalt` | Restriction |
| --- | ---: | ---: | --- |
| FrodoKEM (standard) | 2·`lensec` = 32 / 48 / 64 B | `lensec` = 32 / 48 / 64 B | none; key reuse allowed |
| eFrodoKEM (ephemeral) | `lensec` = 16 / 24 / 32 B | 0 | at most 2^8 ciphertexts per public key |

Sizes in bytes (Table 6), confirmed against every pinned KAT file header:

| Scheme | `pk` | `sk` | `ct` | `ss` |
| --- | ---: | ---: | ---: | ---: |
| FrodoKEM-640-AES / -SHAKE | 9 616 | 19 888 | 9 752 | 16 |
| eFrodoKEM-640-AES / -SHAKE | 9 616 | 19 888 | 9 720 | 16 |
| FrodoKEM-976-AES / -SHAKE | 15 632 | 31 296 | 15 792 | 24 |
| eFrodoKEM-976-AES / -SHAKE | 15 632 | 31 296 | 15 744 | 24 |
| FrodoKEM-1344-AES / -SHAKE | 21 520 | 43 088 | 21 696 | 32 |
| eFrodoKEM-1344-AES / -SHAKE | 21 520 | 43 088 | 21 632 | 32 |

Notes:

- `pk = seedA (16) || b`, where `b = Pack(B, n, nHat)` is `D·n·nHat/8` bytes
  (9 600 / 15 616 / 21 504). For FrodoKEM-640 the entries are packed at 15
  bits, not 16.
- `sk = s (lensec/8) || pk || S^T (2·n·nHat) || pkh (lensec/8)`, where `S^T`
  is stored unpacked as 16-bit coefficients (10 240 / 15 616 / 21 504 bytes)
  and `pkh = SHAKE(pk, lensec)`.
- `ct = c1 || c2 || salt`, with `c1 = D·nHat·n/8` (9 600 / 15 616 / 21 504),
  `c2 = D·nHat·nHat/8` (120 / 128 / 128), and `salt` present only in standard
  FrodoKEM (32 / 48 / 64).
- `ss` has `lensec/8` bytes (16 / 24 / 32); the message `u` (and `mu`) has the
  same length.
- The `sigma`, Renyi order, and divergence values are the FrodoKEM team's
  analysis, not PQCore's; this repository will not claim them independently.

### Registry status

No FrodoKEM row exists in `registry/algorithms.toml` as of 2026-12-20 (rows
23-25 are HQC and the hash/MAC/DRBG rows end at 40). Adding rows is a separate
change outside this plan. The planning target is three rows,
`FrodoKEM-640`, `FrodoKEM-976`, `FrodoKEM-1344`, with `kind = "kem"`,
`approval = "draft"`, `security_category = 0` (not asserted),
`standard = "ISO/IEC 18033-2:2006/Amd 2:2026"`, empty evidence, and no CAVP
certificate. They never become `approved` in this plan. Whether AES/SHAKE and
standard/ephemeral variants get separate rows or share one row per level is an
open question (Section 11).

### Standards status (researched 2026-12-20)

- frodokem.org states that FrodoKEM is standardized by ISO as part of
  ISO/IEC 18033-2:2006/Amd 2:2026 (published June 2026), and that an
  Internet-Draft was submitted to the IRTF CFRG.
- The current I-D is `draft-longa-cfrg-frodokem-04` (2026-12-05,
  Informational, individual submission, no RFC status). It is the freely
  available specification text used by this plan.
- NIST: FrodoKEM was a round 3 alternate candidate and was **not selected**
  for standardization (frodokem.org news, 2022-07-05). There is no FIPS
  standard for FrodoKEM.
- The ISO catalogue page <https://www.iso.org/standard/86890.html> returned
  HTTP 403 from this environment on 2026-12-20; the ISO text is paywalled and
  was not read. The title and publication status are taken from frodokem.org.
- BSI TR-02102-1 (which recommends FrodoKEM at levels 3 and 5) and the ENISA
  EUCC cryptography guidelines recommend FrodoKEM according to frodokem.org;
  those documents were not fetched.
- **Unverified:** whether the ISO amendment and `draft-...-frodokem-04` are
  byte-identical for parameter sets, encodings, and KATs. The plan treats the
  I-D as the accessible basis and flags the difference as an open question.

## 2. Authoritative sources and corpora

Every corpus is consumed in full by the harness; no record is sampled. A
corpus may only be checked in under `testdata/frodokem/` with a `README.md`
recording origin, license, SHA-256 of every file, field format, and the
consuming harness. The 12 current KAT files total roughly 150 MB of hex text,
so the storage format is an open question (Section 11).

| Source | URL | Pin / status |
| --- | --- | --- |
| FrodoKEM project page | <https://frodokem.org/> | Verified 2026-12-20 |
| Specification, CFRG I-D 04 | <https://www.ietf.org/archive/id/draft-longa-cfrg-frodokem-04.txt> | SHA-256 `a3aab0ee723686a857b7e903d060dc3943cfee7036d3bac7db813d614d1851cc` (fetched 2026-12-20) |
| Round-3 specification (2021-06-04) | <https://frodokem.org/files/FrodoKEM-specification-20210604.pdf> | SHA-256 `5c3440b311c7ee4fba8b9a12e0ff567eb75c29fef66843f3eecc16f137164f7d` (fetched 2026-12-20) |
| NIST round-3 submission package | <https://frodokem.org/files/FrodoKEM-20200930.zip> | SHA-256 `ab645b63a781c74cfef5b91ff7211b16cf98592188cfffadb35b47175ea7cf08` (fetched 2026-12-20) |
| ISO/IEC 18033-2:2006/Amd 2:2026 | <https://www.iso.org/standard/86890.html> | Not fetched: paywalled; HTTP 403 on 2026-12-20 |
| Reference implementation | <https://github.com/Microsoft/PQCrypto-LWEKE> | `master` commit `c62e52498779ef52d567e0d65f9fa5cf808c7c8c` (2026-12-16); MIT |
| IACR CiC paper | <https://cic.iacr.org/p/2/3/25> (also <https://eprint.iacr.org/2025/1861>) | Not fetched |
| NIST ACVP corpus | <https://github.com/usnistgov/ACVP-Server> | **None for FrodoKEM.** `gen-val/json-files` has no FrodoKEM directory (checked 2026-12-20) |
| Wycheproof | <https://github.com/C2SP/wycheproof> | **None for FrodoKEM** in `testvectors_v1` (checked 2026-12-20) |
| PQClean | <https://github.com/PQClean/PQClean> | **No FrodoKEM** under `crypto_kem` (checked 2026-12-20) |
| Third-party implementations | <https://github.com/randombit/botan>, <https://github.com/kuking/go-frodokem>, <https://github.com/itzmeanjan/frodokem>, CIRCL PR 311 | Listed by frodokem.org; not fetched, oracle status unverified |

The KAT `.rsp` records use the NIST KEM KAT fields `count`, `seed` (48
bytes), `pk`, `sk`, `ct`, and `ss`, all hexadecimal, with 100 records per file
(`count` 0-99). The 48-byte seed initializes the NIST AES-256-CTR DRBG, which
then feeds key generation followed by encapsulation; the DRBG is reproduced
inside the consuming harness (as in `pqcore-hqc`'s KAT test), never in the
library.

Corpus versions matter:

- The KATs in the NIST round-3 package (`FrodoKEM-20200930/KAT/*.rsp`) are
  **byte-identical** to the current `eFrodoKEM/KAT/*.rsp` files (verified by
  SHA-256). They use the pre-salt construction (`ct` 9 720 / 15 744 / 21 632).
- The current `FrodoKEM/KAT/*.rsp` files use the salted standard construction
  (`ct` 9 752 / 15 792 / 21 696) described by the 2023 Annex and I-D-04.

| KAT file (under `FrodoKEM/KAT/` and `eFrodoKEM/KAT/`) | FrodoKEM SHA-256 | eFrodoKEM SHA-256 |
| --- | --- | --- |
| `PQCkemKAT_19888.rsp` (640-AES) | `ed46a5054b2dca53d60df524ffe3a7f8dfbee58c12ea6465a8ef7d59f8c2fbf4` | `d1e69503e9042f9484b6e01a466865baa607471c63d7e45d2409f639ba161206` |
| `PQCkemKAT_19888_shake.rsp` (640-SHAKE) | `712ed35063d8b8329f610c42d6e3037cd1c24346f85f21651e927d6cb7057b0d` | `604a10cfc871dfaed9cb5b057c644ab03b16852cea7f39bc7f9831513b5b1cfa` |
| `PQCkemKAT_31296.rsp` (976-AES) | `d1bc19050269a99bfa84038ad466688428ebc98417ba35b48a06f3c05aefc9bd` | `32ed6b1622c845b487c3170ce6878df7baae07e90bd2819a19e5960ce04a55f7` |
| `PQCkemKAT_31296_shake.rsp` (976-SHAKE) | `e29858b32dbd88f926e2a45d3d464812642e1df7cd45fcf9c3db4b4c683f45f0` | `32b0ad60047273fb52696f0516acac7ed083e31f5478b416d579ae5e8d8e734c` |
| `PQCkemKAT_43088.rsp` (1344-AES) | `1c866df7985ef3e3ca1402d046778d49c643ec584b8bf25b30baf7a34bcdde34` | `9756f7c8cc88d7048ff6e81fa66425bb1392e35c1d30016c190dba17de15221a` |
| `PQCkemKAT_43088_shake.rsp` (1344-SHAKE) | `05cdb3dad681f448da3b86eaa8404e6555593199b4311b6738fcfabf79f288dd` | `591adc09a718afbc0ac36e1f57a191e557fe4eec7899e078104b9706b75e2f96` |

All 12 files have 100 records and match Table 6 exactly (`pk`, `sk`, `ct`,
`ss`).

## 3. Reuse boundaries

| PQCore component | Reused for FrodoKEM | New work |
| --- | --- | --- |
| `pqcore-hash` | SHAKE128/SHAKE256 for seed expansion, hashing, sampling XOF, and SHAKE-based A generation | AES-128 block cipher is **absent today**; the AES variants need it (see below) |
| `pqcore-secret` | `SecretBytes<19888/31296/43088>`, zeroization helpers, secret matrix buffers | Zeroization audit for very large keys and temporaries |
| `pqcore-ct` | masks, selects, `eq_bytes`, optimization barriers | Constant-time matrix equality and masked selection for implicit rejection |
| `pqcore-types` | `ParameterSet`, `Kem`, `Rbg`, `AlgId`, `Error`/`Result` | Nothing |
| `pqcore-math` | Not required: `q` is a power of two, with no NTT or modular inverse | Z_q matrix arithmetic lives in the FrodoKEM crate |

`pqcore-hash` provides Keccak/SHAKE and SHA-2 but no AES (verified by source
search on 2026-12-20). The AES variants therefore need an AES-128 primitive:
the plan proposes adding a vetted AES-128 to `pqcore-hash` (it is a FIPS 197
primitive and other algorithms may need it) or keeping it crate-local if the
project prefers not to widen the hash crate. This is an open question; only
the SHAKE variants are unblocked. In FrodoKEM, AES-128 is used only with the
public `seedA` as key and public counter blocks as input, so its timing is not
a secret-path concern, but it still needs bit-exact tests against FIPS 197.

### Genuinely new math (not reused)

1. Z_q matrix arithmetic (`A·S + E`, `S'·A + E'`, `S'·B + E"`, `C - B'·S`)
   with fixed loops and power-of-two reduction.
2. `D`-bit packing and unpacking, including the 15-bit non-byte-aligned case
   with MSB-first bit order inside each byte (I-D 6.2 and 6.4). This differs
   from the LSB-first order used everywhere else and is a classic bug source.
3. The error-distribution inversion sampler (`Sample`) over the public
   `T_X` tables and `SampleMatrix`.
4. Matrix A generation: AES-128 counter mode and SHAKE128 row expansion
   (I-D 6.7).
5. Message `Encode`/`Decode` with rounding (`ec`, `dc`).
6. The FrodoPKE and FrodoKEM constructions, the salted FO transform,
   doubled `seedSE` for standard FrodoKEM, and implicit rejection.

## 4. Crate/module layout and typed API

### Layout

```text
crates/algos/pqcore-frodokem/
  src/
    lib.rs        markers, typed API, re-exports, Kem impl
    params.rs     FrodoParams trait, Frodo640 / Frodo976 / Frodo1344, CDF tables
    variant.rs    Prg (Aes128 / Shake128), Mode (Standard / Ephemeral), aliases
    engine.rs     keygen/encaps/decaps orchestration and cleanup
    matrix.rs     Z_q matrices, add/sub/mul-add, reduction by mask
    pack.rs       D-bit Pack/Unpack (15 and 16)
    sample.rs     Sample and SampleMatrix (branchless table scan)
    gen_a.rs      AES-128 counter and SHAKE128 row generation
    encode.rs     Encode/Decode of the message
    pke.rs        FrodoPKE keygen/encrypt/decrypt
    kem.rs        FO transform with salt and implicit rejection
    kernel.rs     FrodoKemKernel trait and PortableFrodoKemKernel
  tests/          metadata, pack, sample, matrix, gen_a, kem, validation, kat
  kani/proofs.rs  bounded harnesses
```

The crate sits in `crates/algos/` but is outside the `pqcore-module`
boundary; no service, CAST, or PCT is added by this plan.

### Markers and sizes

```rust
pub struct Frodo640;   // registry id to be assigned
pub struct Frodo976;
pub struct Frodo1344;

impl ParameterSet for Frodo640 {
    const ALG_ID: AlgId = AlgId::from_registry(/* row to be added */);
    const NAME: &'static str = "FrodoKEM-640";
    const SECURITY_CATEGORY: u8 = 0;      // not asserted
    const PUBLIC_KEY_BYTES: usize = 9616;
    const SECRET_KEY_BYTES: usize = 19888;
}
```

A `FrodoParams: ParameterSet` trait carries `N`, `D`, `B`, `NOISE_D`,
`CDF_TABLE`, `LENSEC`, and `SHAKE_FOR_HASH`. One marker per security level
keeps registry identity stable; the variant axes are zero-sized generic
parameters (`Prg = Aes128 | Shake128`, `Mode = Standard | Ephemeral`) on the
engine, with twelve named aliases such as `Frodo640Shake` and
`EFrodo640Aes`. Because stable Rust has no generic const expressions, a macro
expands the twelve concrete schemes from the parameter table so that every
public signature uses literal array lengths.

### Typed API (proposed)

```rust
pub struct EncapsulationKey<const N: usize>([u8; N]); // the KEM public key
pub struct Ciphertext<const N: usize>([u8; N]);
// `PublicKey<N>` may be exported as an alias of `EncapsulationKey<N>`; the
// name matches `pqcore-mlkem`'s type.

pub type Frodo640EncapsulationKey = EncapsulationKey<9616>;
pub type Frodo640Ciphertext = Ciphertext<9752>;       // standard
pub type EFrodo640Ciphertext = Ciphertext<9720>;      // ephemeral

impl Frodo640Shake {
    pub fn keygen_derand(
        s: &[u8; 16], seed_se: &[u8; 32], z: &[u8; 16],
    ) -> Result<(Frodo640EncapsulationKey, SecretBytes<19888>)>;

    pub fn encaps_derand(
        ek: &Frodo640EncapsulationKey, mu: &[u8; 16], salt: &[u8; 32],
    ) -> Result<(Frodo640Ciphertext, SecretBytes<16>)>;

    pub fn decaps(
        dk: &SecretBytes<19888>, ciphertext: &Frodo640Ciphertext,
    ) -> Result<SecretBytes<16>>;

    pub fn validate_encapsulation_key(bytes: &[u8]) -> Result<()>;
    pub fn validate_ciphertext(bytes: &[u8]) -> Result<()>;
    pub fn pairwise_check(
        ek: &Frodo640EncapsulationKey,
        dk: &SecretBytes<19888>,
        rbg: &mut impl Rbg,
    ) -> Result<()>;
}
```

Decisions:

- `keygen_derand` takes the three seeds separately, in the reference's
  `randombytes` order (`s`, `seedSE`, `z`). Standard FrodoKEM consumes
  `lensec/8`, `2·lensec/8`, and 16 bytes; eFrodoKEM consumes `lensec/8`,
  `lensec/8`, and 16. The NIST KAT DRBG stays in the test harness.
- `encaps_derand` takes `mu` and, for standard FrodoKEM, the salt; eFrodoKEM
  has no salt parameter. `Kem::encaps` draws them from `Rbg`.
- `decaps` never returns an authentication error for a well-formed
  ciphertext: the re-encryption mismatch selects the rejection value `s`
  branchlessly, and the same SHAKE input length is always used.
- Validation is length-based only. Every `D`-bit packed coefficient is a
  valid Z_q element, every `S^T` 16-bit value is accepted by the arithmetic,
  and the salt is arbitrary. An optional consistency check
  (`pkh == SHAKE(pk)`) belongs to `pairwise_check`/self-test, not to the hot
  decapsulation path; inventing rejection rules would be non-conformant.
- `sk` is `SecretBytes` of the full expanded key (19 888 / 31 296 / 43 088).
  There is no seed-only key format in the I-D; if a future standard defines
  one, it is added as a separate type.

## 5. Kernel, acceleration, and hardware boundary

### 5.1 Backend-neutral kernel trait

```rust
pub trait FrodoKemKernel {
    fn mul_add_as_plus_e(&self, out: &mut [u16], seed_a: &[u8; 16],
                         s_transposed: &[u16], e: &[u16], prg: Prg) -> Result<()>;
    fn mul_add_sa_plus_e(&self, out: &mut [u16], seed_a: &[u8; 16],
                         s_prime: &[u16], e_prime: &[u16], prg: Prg) -> Result<()>;
    fn mul_add_sb_plus_e(&self, out: &mut [u16], b: &[u16],
                         s_prime: &[u16], e_double_prime: &[u16]) -> Result<()>;
    fn mul_sub_bs(&self, out: &mut [u16], b_prime: &[u16], s: &[u16]) -> Result<()>;
    fn add(&self, out: &mut [u16], lhs: &[u16], rhs: &[u16]) -> Result<()>;
    fn sub(&self, out: &mut [u16], lhs: &[u16], rhs: &[u16]) -> Result<()>;
    fn pack(&self, out: &mut [u8], matrix: &[u16], rows: usize, cols: usize,
            d: usize) -> Result<()>;
    fn unpack(&self, out: &mut [u16], bytes: &[u8], rows: usize, cols: usize,
              d: usize) -> Result<()>;
}
```

`PortableFrodoKemKernel` is the scalar reference. The trait is `no_std`,
allocation-free, and returns `Result` so accelerators can report typed
failures. Matrix A is never materialized: the multiply operations take
`seedA` and generate rows on the fly, exactly as the reference does. The
error-distribution sampler, `Encode`/`Decode`, and the FO comparison are
**not** kernel operations: they are secret-driven scalar code and must not be
hidden behind a vector interface.

### 5.2 SIMD backend plan

A separate crate `crates/simd/pqcore-frodokem-simd`:

- `#![no_std]`, allocation-free, `#![forbid(unsafe_code)]`, no architecture
  intrinsics, no assembly.
- Lane structure: independent `u16` lanes (for example 8 per group) for the
  matrix multiply-accumulate inner products, widened to `u32`/`u64`
  accumulators and reduced by a fixed mask. No data-dependent shuffles.
- Bit-identical contract: every output coefficient matches the portable
  kernel exactly, checked by `tests/differential.rs` over deterministic edge
  inputs, corpus-derived keys, and every parameter set.
- No reassociation that changes results: Z_q addition and multiplication are
  exact; the only reduction is a mask, so reassociation of the integer sum is
  safe modulo q, but the differential test still decides.

Realistically vectorizable:

| Operation | Vectorizable? | Notes |
| --- | --- | --- |
| `A·S + E`, `S'·A + E'` | Yes | Row-wise multiply-accumulate; A generated row by row |
| `S'·B + E"`, `C - B'·S` | Yes | Dense small-matrix products |
| Matrix add/sub | Yes | Pure elementwise |
| Pack/Unpack, D = 16 | Yes | Little-endian 16-bit loads/stores |
| Pack/Unpack, D = 15 | Partly | Non-aligned bit shifts; keep scalar until a correct vector version is proved |
| A generation (SHAKE) | Delegated | Use `pqcore-hash`; its Keccak kernel owns the acceleration |
| A generation (AES) | Not in this crate | AES is a primitive decision (Section 3); AES-NI is an intrinsic and is excluded by the SIMD rules |
| Sampler | **No** (initially) | Secret-driven table scan and comparisons; scalar masked code |
| Encode/Decode | No | Tiny compared with the matrix work |

No speedup claim is made. The backend is justified only by bit-identical
differential tests and recorded Callgrind counts (Section 10).

### 5.3 Hardware accelerator boundary

Add `crates/platform/pqcore-hw-backend/src/frodokem.rs` mirroring the ML-DSA
and HQC modules:

- `FrodoKemOperation` names the offloaded operations (multiply-add variants,
  multiply-subtract, add, sub, pack, unpack).
- `FrodoKemAccelerator::execute(operation, representation, values: &mut [u64],
  operand: &[u64])` is the datapath contract. Byte strings are packed
  little-endian into words by the adapter with fixed loops; the packing is
  specified and tested.
- `HwFrodoKemKernel<A>` adapts an accelerator to `FrodoKemKernel`.
- `SoftwareFrodoKemAccelerator` is the bit-identical software reference used
  for differential tests.
- `KernelRepresentation::Plain` is supported. `KernelRepresentation::Masked`
  is reserved and **always rejected** with `Error::unsupported`; no masked
  datapath exists.

This is an interface only. No RTL, FPGA, ASIC, or real accelerator exists; no
speedup and no side-channel resistance is claimed without silicon and an
independent evaluation.

## 6. Constant-time analysis

FrodoKEM is structurally friendlier to constant-time code than HQC or FN-DSA:
every loop bound is a public parameter, the modulus is a power of two, and the
error sampler has no rejection. That is an argument, not evidence; nothing is
claimed until the scenarios below are measured.

### What can be constant time

- Matrix arithmetic: fixed loops over `n` and `nHat`; `q` is a power of two,
  so reduction is `& (q - 1)`; no secret-dependent index or branch.
- Packing/unpacking, `Encode`/`Decode`: fixed loops and shifts.
- Error sampling: the I-D's `Sample` walks the **entire** `T_X` table for every
  sample and only needs a branchless comparison and sign application
  (I-D 6.5 explicitly requires constant-time sampling).
- Matrix A generation: `seedA` is public (it is part of `pk`), and AES/SHAKE
  are called with fixed lengths.
- Implicit rejection: constant-time comparison of `B'` with `B"` and `C` with
  `C'`, mask select between `k'` and `s`, then a fixed-length SHAKE.
- Key/ciphertext length validation (public metadata).

### What is intentionally or unavoidably variable time

- Nothing in the core algorithm should be. If the sampler's comparison
  compiles to a branch, that is a defect to fix, not an accepted entry.
- Validation error paths branch on public lengths, which is fine.
- Test-only code (the NIST KAT DRBG) is not part of the library.

Any accepted variability must still be an entry in
`verification/ct/VARIABLE-TIME.md` with location, reason, and justification
before code lands.

### Sampler and validation risks (explicit)

1. `if t > T_X(i)` must compile to a mask/select. A branch leaks the sampled
   error, which is a secret.
2. The sign `(-1)^(r[0])` must be a mask, not `if r[0] & 1 == 1 { -e }`.
3. The table index `i` is the public loop counter, so table reads are
   sequential and cache-safe; the table values are public. This is unlike a
   secret-indexed table.
4. Bounds checks on `T_X` must be eliminated by construction (fixed array
   length `d + 1`), not by a secret-dependent branch.
5. The implicit-rejection comparison must not short-circuit on the first
   mismatching byte and must compare every byte (or coefficient) of both
   matrices; combine the two equality results with `&`.
6. The final select `kHat` must be a mask select over equal-length buffers;
   hashing must use the same input length in both cases.
7. Validation must reject only on public lengths; no coefficient range check
   may reject a valid KAT ciphertext.

### Proposed ctgrind taint scenarios

| Scenario | Tainted input | What it checks |
| --- | --- | --- |
| `frodo-sample` | 16-bit XOF words | Full-table scan, branchless compare and sign |
| `frodo-pack-15`, `frodo-pack-16` | matrix coefficients | Fixed bit manipulation |
| `frodo-mul-add-as-plus-e` | S and E | Fixed matrix loops; A generation is public |
| `frodo-mul-add-sa-plus-e` | S' and E' | Fixed matrix loops |
| `frodo-mul-add-sb-plus-e` | S' and E" | Fixed matrix loops |
| `frodo-mul-sub-bs` | B' and S | Fixed matrix loops |
| `frodo-encode` | message bits | Fixed encode/decode |
| `frodo-implicit-rejection` | two candidate keys + comparison | Mask select, no branch on equality |
| `frodo-backend-pack` | kernel inputs | SIMD backend added no branch |
| `frodo-hw-software` | kernel inputs | Hardware adapter over software accelerator |
| `frodo-decaps-valid` | secret key and ciphertext | Full path once the sampler is proved branchless |

### Callgrind count comparisons

Gated (must be identical Ir/Bc/Bi across secret classes): `frodo-sample`,
`frodo-pack-15`, `frodo-pack-16`, `frodo-mul-add-as-plus-e`,
`frodo-mul-add-sa-plus-e`, `frodo-mul-add-sb-plus-e`, `frodo-mul-sub-bs`,
`frodo-encode`, `frodo-implicit-rejection`, `frodo-backend-pack`,
`frodo-hw-software`.

Recorded but not gated because inputs are public: `frodo-gen-a-aes`,
`frodo-gen-a-shake`. Recorded end-to-end: `frodo-keygen`,
`frodo-encaps`, `frodo-decaps`.

Equal counts are dynamic evidence for the sampled inputs, not a proof.

### Multi-target disassembly review

Add `pqcore-frodokem` and `pqcore-frodokem-simd` to the
`scripts/ct-disasm.sh` filter set and to the `verification/ct-cross` corpus,
then review x86_64, aarch64, thumbv7em, and riscv32imac. Specific targets:

- conditional branches in `Sample` (comparison, sign);
- byte/word loads indexed by anything derived from `S`, `E`, `mu`, or `s`;
- short-circuiting equality in decapsulation;
- shifts by a secret amount in packing (there should be none: shifts depend on
  the public position only);
- division or remainder in `Encode`/`Decode` (there should be none: `q` is a
  power of two);
- stack spills of secret matrices around kernel calls (zeroization).

A review record is static evidence for one commit and toolchain, not a proof.

## 7. Masking analysis

**First-order masking is plausible for the linear parts and is not planned
for the full scheme.**

- Add/sub, packing, `Encode`/`Decode`, and the final select are linear over
  Z_q or GF(2) and mask with additive or Boolean shares.
- Matrix multiplication is bilinear: a masked version needs a masked
  multiplication gadget over Z_q (or a conversion to Boolean shares) with
  fresh randomness. This is well understood but expensive, and the A matrix
  generation is public.
- The sampler needs a masked comparison against public table values and a
  masked sign; the table index is public, so no masked table read is needed.
  The implicit-rejection comparison needs a masked equality and select.
- Leakage evaluation would require gadget-level formal verification, TVLA
  with fixed-vs-random inputs and millions of traces, and eventually silicon
  power/EM measurements. None of that is in this plan.

The hardware seam reserves `KernelRepresentation::Masked` only so a future
design has an interface. It returns `Unsupported` today. **A stub that
rejects `Masked` is not a masked implementation, must never be described as
one, and must never report a masked service indicator.**

## 8. Test plan

| Layer | Plan |
| --- | --- |
| Unit / property | Pack/unpack roundtrip for D = 15 and 16 against the bit-order examples; matrix add/sub inverses; small-n matrix product vs schoolbook; `Sample` support and table boundaries; `Encode`/`Decode` roundtrip for B = 2/3/4; PKE decrypt roundtrip |
| Official KAT | All 12 pinned `.rsp` files (6 standard + 6 ephemeral; AES and SHAKE), 100 records each = 1 200 records, keygen + encaps + decaps, no sampling. The NIST round-3 corpus is the same six ephemeral files and is not duplicated |
| ACVP | No FrodoKEM corpus exists. The harness schema is designed for future JSON and must fail on missing/unknown fields rather than skip. Until then record "not available", not a pass |
| Wycheproof | No FrodoKEM vectors exist. Re-check at implementation time; import in full if upstream adds them |
| Negative / tampered | Flip each byte of `pk`, `sk`, and `ct`; truncate and extend each; corrupt `seedA`, `b`, `c1`, `c2`, and `salt`; wrong seed lengths; implicit rejection must return the rejection value and never the valid key; standard vs ephemeral ciphertext lengths must not be interchangeable |
| Variant matrix | Standard/ephemeral × AES/SHAKE × 640/976/1344; eFrodoKEM usage restriction documented (no runtime counter) |
| no_std / portability | riscv32imac, thumbv7em, aarch64, wasm32, and s390x (big-endian). Bit order is the main risk; every target must reproduce the KATs or be declared unsupported |
| Miri | Pack/unpack, sampler with small tables, small matrix arithmetic, `Encode`/`Decode`; excluded: full KATs and full-size matrix products |
| Valgrind | ctgrind scenarios above; `memcheck` over full KAT decapsulation paths |
| Fuzz | `frodokem_decaps` (arbitrary ciphertext with fixed key), `frodokem_encaps` (arbitrary pk), `frodokem_unpack`, `frodokem_sample`, `frodokem_gen_a` (AES and SHAKE), `frodokem_kat_parse`; bounded campaigns (for example 10 minutes each locally), no unbounded run |
| Stack / size | Initial goals, to be measured and then recorded: FrodoKEM-640 keygen/encaps/decaps ≤ 96 / 128 / 160 KiB; 976 ≤ 144 / 192 / 240 KiB; 1344 ≤ 192 / 256 / 320 KiB. Upstream Table 8 peaks are 72 448 / 102 944 / 123 968 bytes, 111 424 / 158 944 / 189 080 bytes, and 152 688 / 216 552 / 259 784 bytes, so these are realistic targets, not claims. `.text` budget set after the first build |

The KAT harness must fail on missing fields, unknown fields, duplicate
counts, truncated hex, and a record count mismatch. A roundtrip test is not an
implicit-rejection test; both are required.

## 9. Kani plan

| Harness | Property | Bound |
| --- | --- | --- |
| `pack_unpack_roundtrips` | `Unpack(Pack(C)) == C` for D = 15 and 16 | `2 x 2` matrix, symbolic coefficients `< q` |
| `unpack_bounds` | every unpacked coefficient is `< 2^D` | symbolic input bytes |
| `pack_lengths` | output length is exactly `ceil(D·rows·cols/8)` | small dimensions |
| `sample_in_support` | `Sample` returns a value in `[-d, d]` | symbolic 16-bit word, each parameter set's table |
| `encode_decode_roundtrips` | `Decode(Encode(u)) == u` for B = 2/3/4 | symbolic message, `nHat = 8` fixed |
| `matrix_add_sub_inverse` | `(a + b) - b == a` mod q | small matrix, symbolic u16 |
| `mul_accumulator_bounds` | the widest accumulator cannot overflow | fixed `n`, symbolic coefficients |
| `length_validation_never_panics` | arbitrary input lengths return typed errors | fixed arrays |

Expected intractable: full-size matrix multiplication equivalence
(`n = 1344`), the sampler distribution, the DRBG/KAT generation,
end-to-end KEM correctness, and any constant-time or security property. They
are not attempted; `kani/proofs.rs` records why.

## 10. Benchmark plan

Use `verification/bench` with its Callgrind window toggle.

Deterministic (recorded counts, never wall-clock gating):

- `frodo-kernel-mul-add-as-plus-e-{portable,simd,hw-software}` for all three
  parameter sets;
- `frodo-kernel-mul-add-sa-plus-e-*`, `frodo-kernel-mul-add-sb-plus-e-*`,
  `frodo-kernel-mul-sub-bs-*`;
- `frodo-kernel-pack-15-*`, `frodo-kernel-pack-16-*`,
  `frodo-kernel-unpack-*`;
- `frodo-gen-a-aes-*`, `frodo-gen-a-shake-*` (public inputs);
- `frodo-keygen-portable`, `frodo-encaps-portable`, `frodo-decaps-portable`
  (recorded; expected to be stable but not gated).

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
| M0 Scaffold | Crate exists with markers, `FrodoParams`, CDF tables, and size metadata matching I-D-04 Table 6 and the 12 KAT headers; operations return typed `Unsupported`; docs say non-approved; registry rows (if added separately) are `draft` with empty evidence; no module service |
| M1 Core arithmetic | Pack/unpack (15 and 16), sampler, matrix operations, SHAKE-based A generation, `Encode`/`Decode`, FrodoPKE; property tests and Kani small-instance proofs pass |
| M2 KEM and KAT | FO transform with salt, implicit rejection, validators, pairwise check; M2a: six SHAKE KAT files pass byte-for-byte; M2b: six AES KAT files pass after the AES-128 decision; negative and tamper tests |
| M3 SIMD/backend | `FrodoKemKernel`, portable kernel, `pqcore-frodokem-simd` crate; bit-identical differential tests; Callgrind record committed to `docs/BENCHMARKS.md` |
| M4 Hardware boundary | `pqcore_hw_backend::frodokem` with Plain support, Masked rejection test, software accelerator differential test; no hardware claim |
| M5 CT evidence | ctgrind scenarios pass (debug/release), gated Callgrind counts identical across secret classes, disassembly review recorded, `VARIABLE-TIME.md` updated with any accepted entries |
| M6 Docs and decision | `docs/planning/FRODOKEM.md` updated with measured results; `docs/TESTING.md` evidence map; decision recorded that FrodoKEM stays non-approved and outside the boundary (no module service); registry rows remain `draft` |

**No claim until measured.** No acceleration, hardware, masking, or
constant-time claim is made at any milestone before the corresponding
differential test, Callgrind record, or review exists.

### Risks

1. **Corpus/spec drift.** The round-3 KATs are pre-salt and match eFrodoKEM,
   while the salted standard KATs are newer; the ISO text is not readable
   here. Mitigation: pin I-D-04 and every file by SHA-256, label each corpus
   with the construction it matches, and re-import on change.
2. **ISO text differs from the I-D.** The normative ISO amendment is
   paywalled and could differ in encodings or parameters. Mitigation: keep
   the standard layer thin and isolate version-specific constants.
3. **AES-128 is missing.** `pqcore-hash` has no AES, so the AES variants
   cannot start without a primitive decision. Mitigation: SHAKE variants
   first; add AES with FIPS 197 vectors and a documented ownership choice.
4. **Large corpus.** About 150 MB of hex KATs; CI time and repository size
   matter. Mitigation: store compressed or regenerate from the pinned
   implementation; the hash manifest decides.
5. **Large stack and key size.** Upstream stack peaks reach 260 KiB and the
   1344 secret key is 43 KiB. Mitigation: measure, record, and set budgets;
   zeroization audit for every buffer.
6. **Sampler codegen.** Constant time depends on the compiler keeping the
   table scan branchless. Mitigation: ctgrind, Callgrind, and disassembly
   gates before any claim.
7. **Bit-order bugs.** Packing is MSB-first inside each byte while everything
   else is LSB-first, and 15-bit entries are not byte aligned. Mitigation:
   dedicated vectors, big-endian target test, KAT coverage.
8. **eFrodoKEM misuse.** The ephemeral variant MUST be used only with fewer
   than 2^8 ciphertexts per key, and the API cannot enforce usage. Mitigation:
   separate types and documentation; no silent default to ephemeral.
9. **DFR dependence.** Correctness relies on the FrodoKEM team's analysis;
   PQCore cannot independently confirm it.
10. **AES/SHAKE identity.** The SHAKE used for hashing depends on the
    parameter set (SHAKE128 for 640, SHAKE256 for 976/1344), while SHAKE-based
    A generation always uses SHAKE128. Mixing them breaks every KAT.

### Open questions

- Will the registry have 3 rows (one per level) or 12 (per PRG and variant)?
  `AlgId` assignment depends on that, and no FrodoKEM row exists today.
- Does the ISO amendment match I-D-04 for parameter sets, packing, and KATs?
- Where does AES-128 live: `pqcore-hash` or the FrodoKEM crate?
- How is the ~150 MB KAT corpus stored and exercised in CI?
- Should eFrodoKEM be exposed at all, given the 2^8 ciphertext restriction,
  or only behind an explicitly named ephemeral type?
- Will ACVP or Wycheproof ever publish FrodoKEM vectors? ACVP is unlikely
  because NIST does not standardize it.
- Is the 15-bit packing worth a vectorized kernel, or does it stay scalar?
- Does the project want a seed-only secret-key format as an implementation
  cache (like HQC's expanded key), given the 43 KiB expanded key?

## 12. Pinned references

```text
FrodoKEM CFRG Internet-Draft 04 (2026-12-05)
  https://www.ietf.org/archive/id/draft-longa-cfrg-frodokem-04.txt
  sha256 a3aab0ee723686a857b7e903d060dc3943cfee7036d3bac7db813d614d1851cc
FrodoKEM round-3 specification (2021-06-04)
  https://frodokem.org/files/FrodoKEM-specification-20210604.pdf
  sha256 5c3440b311c7ee4fba8b9a12e0ff567eb75c29fef66843f3eecc16f137164f7d
FrodoKEM NIST round-3 submission package (2020-09-30)
  https://frodokem.org/files/FrodoKEM-20200930.zip
  sha256 ab645b63a781c74cfef5b91ff7211b16cf98592188cfffadb35b47175ea7cf08
  KAT/PQCkemKAT_19888.rsp        sha256 d1e69503e9042f9484b6e01a466865baa607471c63d7e45d2409f639ba161206
  KAT/PQCkemKAT_19888_shake.rsp  sha256 604a10cfc871dfaed9cb5b057c644ab03b16852cea7f39bc7f9831513b5b1cfa
  KAT/PQCkemKAT_31296.rsp        sha256 32ed6b1622c845b487c3170ce6878df7baae07e90bd2819a19e5960ce04a55f7
  KAT/PQCkemKAT_31296_shake.rsp  sha256 32b0ad60047273fb52696f0516acac7ed083e31f5478b416d579ae5e8d8e734c
  KAT/PQCkemKAT_43088.rsp        sha256 9756f7c8cc88d7048ff6e81fa66425bb1392e35c1d30016c190dba17de15221a
  KAT/PQCkemKAT_43088_shake.rsp  sha256 591adc09a718afbc0ac36e1f57a191e557fe4eec7899e078104b9706b75e2f96
Reference implementation (Microsoft/PQCrypto-LWEKE, master commit c62e52498779ef52d567e0d65f9fa5cf808c7c8c, 2026-12-16)
  FrodoKEM/KAT/ (standard, salted)
    PQCkemKAT_19888.rsp        sha256 ed46a5054b2dca53d60df524ffe3a7f8dfbee58c12ea6465a8ef7d59f8c2fbf4
    PQCkemKAT_19888_shake.rsp  sha256 712ed35063d8b8329f610c42d6e3037cd1c24346f85f21651e927d6cb7057b0d
    PQCkemKAT_31296.rsp        sha256 d1bc19050269a99bfa84038ad466688428ebc98417ba35b48a06f3c05aefc9bd
    PQCkemKAT_31296_shake.rsp  sha256 e29858b32dbd88f926e2a45d3d464812642e1df7cd45fcf9c3db4b4c683f45f0
    PQCkemKAT_43088.rsp        sha256 1c866df7985ef3e3ca1402d046778d49c643ec584b8bf25b30baf7a34bcdde34
    PQCkemKAT_43088_shake.rsp  sha256 05cdb3dad681f448da3b86eaa8404e6555593199b4311b6738fcfabf79f288dd
  eFrodoKEM/KAT/ (ephemeral, unsalted; identical to the round-3 KATs)
    PQCkemKAT_19888.rsp        sha256 d1e69503e9042f9484b6e01a466865baa607471c63d7e45d2409f639ba161206
    PQCkemKAT_19888_shake.rsp  sha256 604a10cfc871dfaed9cb5b057c644ab03b16852cea7f39bc7f9831513b5b1cfa
    PQCkemKAT_31296.rsp        sha256 32ed6b1622c845b487c3170ce6878df7baae07e90bd2819a19e5960ce04a55f7
    PQCkemKAT_31296_shake.rsp  sha256 32b0ad60047273fb52696f0516acac7ed083e31f5478b416d579ae5e8d8e734c
    PQCkemKAT_43088.rsp        sha256 9756f7c8cc88d7048ff6e81fa66425bb1392e35c1d30016c190dba17de15221a
    PQCkemKAT_43088_shake.rsp  sha256 591adc09a718afbc0ac36e1f57a191e557fe4eec7899e078104b9706b75e2f96
```

All hashes were computed on 2026-12-20 from the fetched files. Upstream
repositories and the I-D may update; a corpus is re-pinned when it changes.
