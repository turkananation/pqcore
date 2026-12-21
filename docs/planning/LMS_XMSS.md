# LMS/HSS and XMSS/XMSS^MT implementation plan

Status: **planning only.** This document changes no code, no registry row,
and no existing document. It makes no validation, certification, security,
or side-channel claim. LMS/HSS and XMSS/XMSS^MT are implemented for future
FIPS 140-3 validation only if and when that work happens; today nothing is
validated. Software key generation and signing are a **non-approved
development feature**: SP 800-208 §8.1 restricts approved key generation and
signature generation to hardware cryptographic modules.

| Field | Value |
| --- | --- |
| Algorithms | LMS/HSS (RFC 8554), XMSS/XMSS^MT (RFC 8391) |
| Approval basis | NIST SP 800-208 (October 2020); it supplements FIPS 186-5 |
| Registry rows | `LMS-SHA256-M32-H10` (id 19), `XMSS-SHA2-256-H10` (id 20), both `draft`, representative only |
| Crates today | `crates/algos/pqcore-lms`, `crates/algos/pqcore-xmss` (verification-only scaffolds, typed `Unsupported`) |
| Boundary | Verification is an approved software service candidate (PQC-STH-002); signing is hardware-track (PQC-ALG-005) |
| Plan date | 2026-12-21 |

## 1. Scope and non-goals

### Scope

Plan complete, conforming support for:

- **LMS/HSS verification** for every parameter set approved by SP 800-208,
  using RFC 8554 and the hash-function extensions of RFC 9858.
- **XMSS/XMSS^MT verification** for every SP 800-208-approved parameter set,
  including the SHA-256/192, SHAKE256/256, and SHAKE256/192 sets that SP 800-208
  adds to RFC 8391.
- **Software key generation and signing** as a non-approved development
  feature, with the service indicator reporting `NonApproved`, following the
  existing boundary rule (PQC-ALG-005, PQC-STH-002).
- **Hardware signing boundary**: a backend-neutral kernel trait, a safe SIMD
  backend, and a hardware accelerator/signing seam whose only real
  implementation today is a bit-identical software reference.
- **Stateful-signature discipline**: durable, atomic, anti-rollback state;
  crash consistency; multi-process and multi-device safety; provisioning and
  backup.
- **Efficient Merkle traversal**: BDS, fractal traversal, caching, and
  space-time trade-offs with concrete data structures and memory budgets.

### Non-goals

- No `approved` or `approved-conditional` registry row, no module service, no
  CAVP/ACVP certificate, no CMVP submission.
- No claim that any implementation here is secure, validated, or
  side-channel resistant.
- No masked implementation. `KernelRepresentation::Masked` is reserved and
  always rejected; a function that rejects `Masked` is not a masked
  implementation.
- No claim of hardware acceleration or a real accelerator. The hardware
  boundary is an interface plus a software reference.
- No private-key export in v1. SP 800-208 §8.1 forbids export of private
  keying material; NIST's HBS project page says a revision that would enable
  export is in progress (fetched 2026-12-21). That revision is not public.
- No change to `pqcore-types`, registry rows, or the `StatefulSignature`
  trait in this plan. Proposed APIs are sketches for review.

## 2. Standards basis and conformance

### 2.1 Authority map

| Source | What it governs | Status |
| --- | --- | --- |
| RFC 8554 | LMS, LM-OTS, HSS formats and algorithms | Informational IRTF RFC |
| RFC 8391 | XMSS, WOTS+, XMSS^MT formats and algorithms | Informational IRTF RFC |
| SP 800-208 | Approved subset, 192-bit variants, hardware and state requirements | NIST Special Publication |
| RFC 9858 | Additional HSS/LMS parameter sets; assigns the numeric ids SP 800-208 left TBD | Informational IRTF RFC, October 2025 |
| RFC 10033 | State and backup management guidance for stateful HBS | Informational IETF RFC, September 2026 |
| FIPS 186-5 | Digital-signature parent standard that SP 800-208 supplements | FIPS |
| IANA registries | LMS/LM-OTS and XMSS/XMSS^MT/WOTS+ numeric identifiers | Live registries |

On FIPS 186-5: the CSRC HBS project page states that SP 800-208 supplements
FIPS 186 by approving XMSS and LMS. The FIPS 186-5 text itself contains no
occurrence of "LMS", "XMSS", "800-208", or "hash-based" (checked in the
fetched PDF on 2026-12-21). The plan therefore treats SP 800-208 as the
approval basis and does not claim that FIPS 186-5 independently specifies
these schemes.

### 2.2 Parameter sets

SP 800-208 approves four hash-function families for both schemes:
SHA-256, SHA-256/192, SHAKE256/256, and SHAKE256/192 ("/192" means
`T192`, the leftmost 192 bits).

#### LMS/HSS

- **LM-OTS**: `n ∈ {32, 24}`, `w ∈ {1, 2, 4, 8}`. Sixteen approved sets
  (four `w` values for each of four hash functions). `p` and `ls` depend only
  on `n` and `w`:

| n | w | p | ls | LM-OTS signature bytes `4+n(p+1)` |
| ---: | ---: | ---: | ---: | ---: |
| 32 | 1 | 265 | 7 | 8516 |
| 32 | 2 | 133 | 6 | 4292 |
| 32 | 4 | 67 | 4 | 2180 |
| 32 | 8 | 34 | 0 | 1124 |
| 24 | 1 | 200 | 8 | 4828 |
| 24 | 2 | 101 | 6 | 2452 |
| 24 | 4 | 51 | 4 | 1252 |
| 24 | 8 | 26 | 0 | 652 |

  Numeric ids: `LMOTS_SHA256_N32_W*` = 0x01-0x04, `LMOTS_SHA256_N24_W*` =
  0x05-0x08, `LMOTS_SHAKE_N32_W*` = 0x09-0x0C, `LMOTS_SHAKE_N24_W*` =
  0x0D-0x10 (IANA, assigned by RFC 9858 for the latter three groups).
- **LMS tree**: `h ∈ {5, 10, 15, 20, 25}` for each hash function, twenty
  approved sets. `m = n`. Numeric ids: `LMS_SHA256_M32_H*` = 0x05-0x09,
  `LMS_SHA256_M24_H*` = 0x0A-0x0E, `LMS_SHAKE_M32_H*` = 0x0F-0x13,
  `LMS_SHAKE_M24_H*` = 0x14-0x18.
- **HSS**: `L ∈ [1, 8]` levels. Each level has its own LMS/LM-OTS parameter
  sets, but every level must use the same hash function (SP 800-208 §4).
  `L=1` is `u32str(0) || lms_signature` and must be supported for
  interoperability (RFC 8554 §6).

The two registry rows are representative, not the full list: row 19 names
`LMS_SHA256_M32_H10` but does not name an LM-OTS parameter, even though an LMS
instance needs both typecodes. Resolving that modelling gap is a separate
registry decision (Section 7.11).

#### XMSS/XMSS^MT

- **WOTS+**: `w = 16`, `len = 67` for `n = 32`, `len = 51` for `n = 24`.
  Numeric ids: `WOTSP-SHA2_256` 0x01, `WOTSP-SHA2_192` 0x05,
  `WOTSP-SHAKE256_256` 0x06, `WOTSP-SHAKE256_192` 0x07.
- **XMSS**: `h ∈ {10, 16, 20}`, twelve approved sets (three heights for each
  of four hash functions).
- **XMSS^MT**: `h/d ∈ {20/2, 20/4, 40/2, 40/4, 40/8, 60/3, 60/6, 60/12}`,
  thirty-two approved sets (eight splits for each of four hash functions).

| Hash function | XMSS heights | XMSS^MT `h/d` | WOTS+ id |
| --- | --- | --- | --- |
| SHA-256 | 10, 16, 20 | 20/2, 20/4, 40/2, 40/4, 40/8, 60/3, 60/6, 60/12 | `WOTSP-SHA2_256` |
| SHA-256/192 | 10, 16, 20 | same eight | `WOTSP-SHA2_192` |
| SHAKE256/256 | 10, 16, 20 | same eight | `WOTSP-SHAKE256_256` |
| SHAKE256/192 | 10, 16, 20 | same eight | `WOTSP-SHAKE256_192` |

All numeric identifiers are in SP 800-208 Tables 10-17 and the IANA XMSS
registry (pinned in Section 8). Naming caveat: RFC 8391's `XMSS-SHAKE_*`
sets use SHAKE128, while SP 800-208's `XMSS-SHAKE256_*` sets use SHAKE256.
The plan uses the SP 800-208/IANA names and never treats them as synonyms.
RFC 8391 also defines `n=64` SHA-512/SHAKE256 sets and SHAKE128 sets;
SP 800-208 does not approve them, so they are out of scope.

No NIST security category is asserted for any row. SP 800-208 does not
assign categories, and the existing registry rows keep
`security_category = 0`.

### 2.3 Key and signature sizes

All values are computed from the RFC encodings and are exact byte counts,
not measurements.

**LMS/HSS:**

```text
LM-OTS signature       = 4 + n*(p + 1)
LMS public key         = 4 + 4 + 16 + m           = 24 + n
LMS signature          = 4 + (4 + n*(p + 1)) + 4 + h*n
                       = 12 + n*(p + 1 + h)
HSS public key         = 4 + (24 + n)              = 28 + n
HSS signature (L)      = 4
                       + sum(i=0..L-2) [ LMS_sig(i) + LMS_pub(i+1) ]
                       + LMS_sig(L-1)
```

Ranges: LM-OTS 652-8516 bytes; LMS signature 780-9324 bytes
(`n=24,w=8,h=5` minimum, `n=32,w=1,h=25` maximum); LMS public key 48/56;
HSS public key 52/60. A worst-case `L=8` HSS signature is
`4 + 7*(9324 + 56) + 9324 = 74 988` bytes; a typical two-level one is a few
KiB. `HSS signature` is variable-length by design, so the API must parse it,
not assume a fixed size.

**XMSS/XMSS^MT:**

```text
XMSS public key        = 4 + n + n                 = 4 + 2n
XMSS signature         = 4 + n + len*n + h*n
                       = 4 + n*(len + h + 1)
XMSS^MT public key     = 4 + 2n
XMSS^MT signature      = ceil(h/8) + n + d*len*n + h*n
                       = ceil(h/8) + n*(1 + d*len + h)
```

XMSS public key is 68 bytes (`n=32`) or 52 (`n=24`). XMSS signature is
1492-2820 bytes. XMSS^MT signature is 2955 bytes (`20/2`, `n=24`) up to
27 688 bytes (`60/12`, `n=32`); worked examples: `20/2` `n=32` = 4963,
`40/8` `n=32` = 18 469, `60/12` `n=32` = 27 688.

**Secret material and state** are implementation-defined in both RFCs. The
XMSS reference core uses `index_bytes + 4n` for the key (index, `SK_SEED`,
`SK_PRF`, root, `SEED`) plus a separate BDS state; LMS needs `SEED` and `I`
per level plus the HSS index. Section 5 budgets the traversal state.

### 2.4 Component functions and domain separation

**LMS / LM-OTS (RFC 8554 §4-6, RFC 9858 §2):**

- `H` is the selected hash: SHA-256, `T192(SHA-256)`, SHAKE256/256, or
  SHAKE256/192. All hashes are domain-separated by a 16-byte tree identifier
  `I` and a two-byte domain constant:
  - `D_PBLC = 0x8080` (LM-OTS public-key compression),
  - `D_MESG = 0x8181` (message digest),
  - `D_LEAF = 0x8282` (LMS leaf),
  - `D_INTR = 0x8383` (LMS interior node).
- LM-OTS chain: `tmp = H(I || u32str(q) || u16str(i) || u8str(j) || tmp)`,
  `j < 2^w - 1`.
- Checksum: `sum = Σ ((2^w - 1) - coef(Q, i, w))`, output `sum << ls`, then
  `Q || Cksm(Q)` is consumed as `w`-bit digits.
- Private-key expansion (SP 800-208 §6.1 requires it):
  `x_q[i] = H(I || u32str(q) || u16str(i) || u8str(0xff) || SEED)`.
- HSS nests `L` LMS trees; level `i` signs the public key of level `i+1`;
  the final level signs the message.

**XMSS / WOTS+ (RFC 8391 §3-5, SP 800-208 §5):**

- Address `ADRS` is 32 bytes: layer (4), tree (8), type (4), then
  type-specific words. Types: 0 OTS, 1 L-tree, 2 hash tree.
  `keyAndMask` selects key, mask 0, mask 1 (and mask 2 for L-trees).
- `F`, `H`, `H_msg`, `PRF`, `PRFkeygen` are keyed hash calls with a fixed
  prefix: 32-byte padding for SHA-256 and SHAKE256/256 sets, 4-byte padding
  for SHA-256/192 and SHAKE256/192 sets. For SHA-256 sets the prefix is
  `toByte(0..4, 32)`; for SHA-256/192 sets `toByte(0..4, 4)` followed by
  `T192`; for SHAKE256/256 `toByte(0..4, 32)` with 256-bit output; for
  SHAKE256/192 `toByte(0..4, 4)` with 192-bit output.
- L-tree compresses `len` WOTS+ public values to one leaf with randomized
  hashing; the main tree hashes pairs with `RAND_HASH(LEFT, RIGHT, SEED,
  ADRS)`.
- `H_msg` binds `r || root || toByte(idx_sig, n)` and the message.
  Note the index is encoded in `n` bytes here, not in `index_bytes`.
- `r = PRF(SK_PRF, toByte(idx_sig, 32))`; XMSS signing therefore consumes no
  fresh randomness, while LMS signing does (`C` must come from an approved
  RBG, SP 800-208 §6.1). The signing RNG interface must reflect that.

### 2.5 Encoding rules

- Everything is big-endian; integers are `u32str`/`u16str`/`u8str` as
  defined by the RFCs.
- LMS objects start with 32-bit typecodes; HSS signatures start with the
  level count and each nested LMS object repeats its own typecodes.
- XMSS objects start with the 32-bit OID. XMSS public key is
  `OID || root || SEED`.
- XMSS signature index is 4 bytes for XMSS and `ceil(h/8)` bytes for
  XMSS^MT (3 for h=20, 5 for h=40, 8 for h=60).
- Parsers must be strict: exact lengths, known typecodes/OIDs, matching
  nested typecodes, `q < 2^h` / `idx < 2^h`, `Nspk + 1 == L`, and no trailing
  bytes. RFC 8554 §6.3 already requires the `Nspk` check.
- The XDR definitions in RFC 8554 §3.3 and RFC 8391 Appendices A-C are the
  machine-readable form; SP 800-208 Appendices A-B add the extension values.

### 2.6 Provisional items

1. **SP 800-208 revision.** NIST's HBS project page says a revision enabling
   key export is in progress. Its contents, controls, and date are unknown;
   nothing in this plan depends on it.
2. **TBD identifiers in SP 800-208.** The 2020 PDF marks the non-SHA-256
   parameter sets TBD. RFC 9858 (October 2025) and IANA now assign them.
   Treat IANA as authoritative for numbers and SP 800-208 as authoritative
   for approval; this discrepancy is documented, not guessed away.
3. **XMSS registry URL.** The IANA XMSS registry is at
   `xmss-extended-hash-based-signatures`; the shorter name does not exist.
4. **LMS parameter modelling.** The registry row names only the LMS tree.
   The LM-OTS set must be carried somewhere (Section 7.2).
5. **Security categories.** Unasserted; no source assigns NIST categories to
   these parameter sets.

## 3. Stateful-signature discipline (highest risk)

### 3.1 Why this is the catastrophic failure mode

Reusing one OTS key for two different messages breaks these schemes
completely: the two signatures expose enough chain positions to forge
(RFC 8554 §1.1, RFC 8391 §1.1, SP 800-208 §9.1). The repository threat model
lists "Index -> OTP reuse after power loss" as a catastrophic risk and
records that real eFuse/OTP behavior is unvalidated. RFC 10033 §1 and §4
state the same problem for state and backup management.

SP 800-208 §8.1 is explicit: on accepting a signing request the module
**shall increment the leaf index and store the incremented value in
non-volatile storage before exporting a signature or accepting another
request**. A design that persists after releasing the signature is
non-conforming, even if it usually works.

### 3.2 State model and invariants

Following RFC 10033 §2.1, separate:

- **Static private key material**: `SEED`/`S_XMSS`, `SK_PRF`, `I`, root,
  public seed. Immutable for the key's life.
- **Mutable state**: leaf counters, cached authentication path, BDS/fractal
  state, cached signed child public keys. Changes on every signature.

Invariants enforced by types and tests:

| Id | Invariant |
| --- | --- |
| ST-1 | A reserved index is never released back to the pool. |
| ST-2 | A signature is released only after its reserved index is durable. |
| ST-3 | The durable index never decreases, across crashes, reboots, restores, or processes. |
| ST-4 | At most one writer owns a key at a time. |
| ST-5 | Exhaustion is reported once no unused index remains, and counters never wrap. |
| ST-6 | State is bound to the key and the device; a copied state file is rejected or detected. |
| ST-7 | Every failure between reservation and release burns an index rather than reusing one. |

### 3.3 Index-space arithmetic

For HSS, state is a vector of level counters, not one integer: `L=8` and
`h=25` give 200 bits of index space, more than `u64`. Use `[u32; 8]` with
explicit carry and a per-level exhausted flag. XMSS^MT height is at most 60,
so one `u64` suffices; the wire index is `ceil(h/8)` bytes. Both encodings are
big-endian on the wire and must round-trip through the range checks in
Section 7.5.

### 3.4 Durable record and commit protocol

Proposed record (encoding is versioned and length-prefixed):

```text
magic "PQC-HBS" | version u16 | params id u32 | key id [u8;32]
generation u64 | counter floor u64 | level u8 | index [u32; 8]
state payload (auth path / BDS / cached sigs) | tag [u8;32]
```

The tag is HMAC-SHA-256 over the header and payload with a device-bound key
(`pqcore-hash::hmac_sha256`, compared with `pqcore-ct::eq_bytes`). The tag
gives integrity, not rollback resistance; only a monotonic counter gives
that.

Two-slot journal (A/B) per key:

1. Acquire an exclusive lock (Section 3.5).
2. Read both slots, verify tags, take the valid record with the highest
   `(counter floor, generation)`.
3. Check it equals the caller's expected state, else `InvalidState`.
4. **Reserve**: write `generation + 1` and the advanced index to the
   inactive slot; `fsync`/`FlushFileBuffers`/flash program-verify it.
5. Advance the hardware monotonic counter to at least the new generation,
   if one exists.
6. Only now compute the signature for the reserved index.
7. Zeroize transient OTS/WOTS values, then release the signature.

Reserving *before* signing is stronger than the §8.1 minimum (which requires
the increment to be durable before export, not necessarily before the
computation): a crash burns an index but can never reuse one. On restart the
loader takes the maximum valid record; if the counter is ahead of the record,
it burns indices until the record catches up. It never rolls the counter
back.

`StateStore::advance(expected, next)` in `pqcore-types` already has the right
shape (compare-and-swap on `expected`). The algorithm crates own the record
encoding; `pqcore-platform-std` and platform crates own the durability
implementation.

### 3.5 Anti-rollback, multi-process, multi-device

**Anti-rollback.** Software alone cannot stop an attacker who can copy and
restore storage. Required options, in decreasing strength:

1. Hardware monotonic counter (TPM NV counter, secure element, OTP/eFuse).
2. State sealed to a device secret (rollback still possible if the whole
   device state is cloned).
3. State MAC only (integrity, no rollback resistance) - documented as
   insufficient for hostile storage.

**Multi-process.** One exclusive writer: OS file lock (`flock`/`LOCK_EX`,
`LockFileEx`) plus an in-process mutex. Record PID and boot id; refuse a
stale lock unless explicitly recovered. Signing in a forked child is
forbidden; detect a changed PID and fail the reservation. VM snapshots and
live cloning are the same hazard as copying a state file (RFC 10033 §4).

**Multi-device.** Never copy a stateful key. Availability comes from
independent keys, distributed multi-tree (SP 800-208 §7), sectorization, or
interval reservation (RFC 10033 §5.2, §5.3, §5.9). Each device owns a
disjoint signing space. A future key-export/key-transfer design (if the
SP 800-208 revision permits it) is a separate project with two-phase
transfer, deletion of the source, and a hardware counter; it is not v1.

### 3.6 Provisioning, backup, and recovery

- **Provisioning**: key generation inside the target device or module; only
  public material leaves. SP 800-208 §8.1 forbids private-key export.
- **Backup**: because export is forbidden, the plan follows the options in
  SP 800-208 §7 and RFC 10033: multiple public keys accepted by clients,
  distributed multi-tree, sectorization, and (with an explicit ceremony and
  irreversible deletion) the seed-backup strategy of RFC 10033 §6. Every
  option trades availability against the risk of a cloned state.
- **Recovery**: a recovered device must be proven at or ahead of the lost
  device's state. Time-window or pre-assigned-index schemes can guarantee
  that by waiting for the next window (RFC 10033 §5.7-5.8); they are
  documented as operational options, not implemented in v1.
- No backup mechanism in this plan is claimed safe. The plan documents the
  residual risk instead.

### 3.7 Tests that must demonstrate no index reuse under the model

A test can demonstrate safety under a fault model; it cannot prove it for
all storage and hardware. The plan states exactly that.

| Test | What it does | Property |
| --- | --- | --- |
| `state_never_reuses_under_crash` | Model store with a fail point at every write/sync boundary; random crash/reopen sequences; record every released signature. | ST-1, ST-2, ST-7 |
| `state_rejects_stale_expected` | Present an older record to `advance`. | ST-3 |
| `second_writer_is_rejected` | Two signers open the same store; the second must fail. | ST-4 |
| `copied_state_is_detected` | Copy the slot files to a second device identity. | ST-6 |
| `counter_ahead_burns_indices` | Counter ahead of the journal; ensure indices are skipped, never reused. | ST-3, ST-7 |
| `exhaustion_before_wrap` | Drive to `2^h - 1` for `h=5`, and HSS carry at every level. | ST-5 |
| `torn_write_falls_back` | Truncate/corrupt one slot at every offset. | ST-2, ST-3 |
| `reservation_is_not_cloneable` | `ReservedIndex` is not `Clone`/`Copy` and has no public constructor. | ST-1 |
| `hss_carry_signs_parent_once` | Bottom tree exhausts; parent advances exactly once and cached signatures are reused, never re-signed. | SP 800-208 §8.1 footnote 9 |
| `xmssmt_layer_partition` | Index split into layer/tree/leaf reconstructs exactly. | ST-3 |

Kani harnesses (Section 7.5) cover the abstract state machine: monotonic
generation, no wrap, carry bounds, and decode bounds. Filesystem durability
is outside any proof harness; it is covered by the fault-injection tests and
by platform review.

## 4. Software and hardware signing paths

### 4.1 Backend-neutral kernel traits

The existing crates are verification-only; the plan adds a kernel seam per
algorithm, following the ML-DSA/SLH-DSA convention (`no_std`,
allocation-free, `Result`-returning, no `unsafe`).

```rust
// pqcore-lms/src/kernel.rs (proposed)
pub trait LmsKernel {
    /// Hash with LMS domain separation: H(I || u32str(q) || u16str(d) || parts)
    fn hash_ots(&self, id: &[u8; 16], q: u32, domain: u16,
                parts: &[&[u8]], out: &mut [u8]) -> Result<()>;
    /// One LM-OTS chain step batch: p chains, fixed digits.
    fn chain_batch(&self, id: &[u8; 16], q: u32,
                   starts: &[u8], steps: &[u8], out: &mut [u8]) -> Result<()>;
    /// LMS leaf/interior node hashes, batched.
    fn tree_hash_batch(&self, id: &[u8; 16], node_nums: &[u32],
                       children: &[u8], out: &mut [u8]) -> Result<()>;
}

// pqcore-xmss/src/kernel.rs (proposed)
pub trait XmssKernel {
    fn f(&self, seed: &[u8], adrs: &Address, msg: &[u8], out: &mut [u8]) -> Result<()>;
    fn h(&self, seed: &[u8], adrs: &Address, msg: &[u8], out: &mut [u8]) -> Result<()>;
    fn h_msg(&self, key: &[u8], msg: &[&[u8]], out: &mut [u8]) -> Result<()>;
    fn prf(&self, key: &[u8], adrs: &Address, out: &mut [u8]) -> Result<()>;
    fn prf_keygen(&self, key: &[u8], msg: &[u8], out: &mut [u8]) -> Result<()>;
    fn wots_chain_batch(&self, seed: &[u8], adrs: &Address,
                        starts: &[u8], steps: &[u8], out: &mut [u8]) -> Result<()>;
    fn ltree_batch(&self, seed: &[u8], adrs: &Address,
                   leaves: &[u8], out: &mut [u8]) -> Result<()>;
    fn tree_hash_batch(&self, seed: &[u8], adrs: &Address,
                       left: &[u8], right: &[u8], out: &mut [u8]) -> Result<()>;
}
```

`PortableLmsKernel` and `PortableXmssKernel` are the scalar references.
Backends implement the same traits; the contract is bit-identical output,
not approximate equality. The stateful signing boundary is separate from the
hashing kernel (Section 4.4).

### 4.2 Safe `no_std` SIMD backends

Two new crates, `crates/simd/pqcore-lms-simd` and
`crates/simd/pqcore-xmss-simd`, mirroring `pqcore-slhdsa-simd`:

- `#![no_std]`, allocation-free, `#![forbid(unsafe_code)]`, no architecture
  intrinsics, no assembly, no `std::simd`.
- Lane-structured groups (4 lanes, matching the existing SLH-DSA backend)
  over independent work: LM-OTS/WOTS chains, leaves of a tree level, L-tree
  nodes, and independent treehash instances.
- SHA-256 multi-buffer interleaving across lanes; SHAKE256 batched through
  the existing Keccak sponge API. Reuse `pqcore-hash` for every primitive.
- Differential tests against the portable kernel over deterministic edges,
  corpus private keys, and every stage (chain, L-tree, tree level). A target
  that cannot reproduce the portable bytes is reported unsupported rather
  than allowed to differ.
- No speedup claim. Justification is only bit-identical differential tests
  plus recorded Callgrind counts.

### 4.3 Hardware accelerator and signing boundary

Add `crates/platform/pqcore-hw-backend/src/lms.rs` and `xmss.rs`, mirroring
the existing ML-DSA/SLH-DSA seam:

- `LmsOperation` / `XmssOperation` enums naming offloaded operations
  (OTS chain batch, tree-node batch, L-tree batch, WOTS+ batch, H_msg).
- `LmsAccelerator` / `XmssAccelerator` datapath traits with portable
  defaults.
- `HwLmsKernel<A>` / `HwXmssKernel<A>` adapters.
- `SoftwareLmsAccelerator` / `SoftwareXmssAccelerator` bit-identical
  references.
- `KernelRepresentation::Plain` supported; `Masked` always rejected with
  `Unsupported`.

The **stateful** hardware boundary is where SP 800-208 actually expects
signing. It is a signing trait, not a hash kernel:

```rust
// pqcore-lms/src/state.rs (proposed; mirrored in pqcore-xmss)
pub struct ReservedIndex { /* private; !Clone, !Copy, must_use */ }

pub trait StatefulSigner {
    type Signature;
    /// Durably reserve the next index. Returning commits it forever.
    fn reserve(&mut self) -> Result<ReservedIndex>;
    /// Sign with a reservation and release the signature.
    fn sign_reserved(&mut self, index: ReservedIndex,
                     message: &[u8], out: &mut Self::Signature) -> Result<()>;
}
```

The typestate makes "sign without reservation" unrepresentable. Software and
hardware backends implement the same trait, and the same test suite runs
against both (the hardware one is a software reference today).

### 4.4 RNG, secure counter, and key-storage interfaces

| Concern | Software path | Hardware path |
| --- | --- | --- |
| RNG | `pqcore_types::Rbg` (`pqcore-drbg`) | device TRBG/DRBG inside the module boundary; SP 800-208 §6 requires an approved RBG |
| Counter | journal generation + optional TPM/eFuse adapter | monotonic counter that cannot decrement, read/advance atomically |
| Key storage | `SecretBytes` in process memory, zeroized; state file with MAC | opaque handle; secret bytes never cross the API |
| State storage | `StateStore` (file, flash journal) | protected NV memory managed by the module |
| Signing | `SoftwareSigner<S: StateStore, R: Rbg>` | `HwSigner<H: HwKeyStore, C: MonotonicCounter>` |

```rust
pub trait MonotonicCounter {
    fn read(&mut self) -> Result<u64>;
    /// Must fail rather than move backwards.
    fn advance_to(&mut self, value: u64) -> Result<()>;
}

pub trait HwKeyStore {
    type Handle;
    fn open(&mut self, selector: &KeySelector) -> Result<Self::Handle>;
    fn public_key(&self, key: &Self::Handle, out: &mut [u8]) -> Result<()>;
    // Signing goes through StatefulSigner; no method returns secret bytes.
}
```

A hardware backend must reject a counter read lower than its last observed
value, and must never expose a raw secret-key buffer. The software backend
implements the same traits so differential tests can run unchanged.

## 5. Efficient Merkle traversal

### 5.1 Baselines

- **Key generation / root**: treehash over `2^h` leaves with an `h`-node
  stack (RFC 8554 Appendix C; RFC 8391 §4.1.6). Cost is `O(2^h)` hashes;
  `h=25` is impractical in software (`2^25` leaves, each with many hashes).
- **Naive signing**: recompute the authentication path per signature,
  `O(2^h)` per signature. Acceptable only for `h ≤ 10` and tests.
- **Leaf recomputation**: each leaf is an OTS/L-tree computation
  (`len*(w-1)` chain steps plus L-tree for XMSS; `p*(2^w-1)` plus `K` for
  LMS).

### 5.2 BDS: concrete data structure and memory

Buchmann-Dahmen-Schneider traversal keeps the authentication path and
schedules treehash instances so the amortized cost per signature is one
leaf computation. A concrete layout, following the CC0 XMSS reference
(`xmss_core_fast.c`, structure reviewed 2026-12-21):

```rust
pub struct BdsState<const N: usize> {
    auth: [[u8; N]; 32],                 // h nodes
    keep: [[u8; N]; 16],                 // h/2 nodes
    stack: [[u8; N]; 33],                // h+1 nodes
    stack_levels: [u8; 33],
    treehash: [TreeHash; 32],            // h - k instances
    retain: [[u8; N]; 16],               // (2^k - k - 1) nodes
    next_leaf: u64,
}

pub struct TreeHash {
    height: u8,
    next_idx: u64,
    stack_usage: u8,
    completed: bool,
    node: [u8; N],
}
```

State bytes at `k = 0` are approximately `(2.5h + 1)·n + 7h + small`:
about 0.5 KiB (`h=5`), 0.9 KiB (`h=10`), 1.4 KiB (`h=16`), 1.8 KiB (`h=20`),
for `n=32`. XMSS^MT keeps one such state per layer (`d` layers): about
1.8 KiB for `20/2`, 3.8 KiB for `40/8`, 5.6 KiB for `60/12`.

`k` trades memory against active treehash instances: `k=0` keeps `h`
instances and no retained nodes; larger `k` retains `2^k - k - 1` nodes and
keeps `h - k` instances. The exact worst-case update bound is taken from
the BDS paper at implementation time, not asserted here.

Critical limitation: BDS must still compute the initial tree (`O(2^h)`),
and it cannot survive losing its state. In HSS/XMSS^MT the state is part of
the secret key and must be journaled exactly like the index (Section 3).
The XMSS reference increments the index *after* computing the signature
(with a comment that production code would update there); that ordering is
**not** a model for PQCore, which reserves first.

### 5.3 Fractal / multi-layer traversal

For XMSS^MT and HSS, treehash work at each layer is independent but must be
scheduled so a single signature does not trigger a burst. Fractal traversal
generalizes BDS to arbitrary hyper-tree shapes by interleaving the per-layer
state updates (Jakobsson, Leighton, Micali, Szydlo, CT-RSA 2003 - literature
pointer, not fetched in this session). Plan:

1. Implement BDS per layer first (simple, testable).
2. Add a fractal scheduler behind a feature flag, keeping the same durable
   state interface.
3. Compare Callgrind counts and worst-case per-signature counts; record,
   do not claim.

HSS has an extra rebalancing event when a lower tree is exhausted: generate
the next tree and sign its root with the parent OTS exactly once, cache that
signature, and never re-sign (SP 800-208 §8.1 footnote 9 forbids re-signing
the same root with the same OTS, even for the same message, because of fault
attacks). Generation can be precomputed in the background so the latency
spike is moved off the signing path.

### 5.4 Caching and precomputation

| Cache | Bytes | Useful when |
| --- | --- | --- |
| Authentication path (`h·n`) | 120-800 B (n=24,h=5 to n=32,h=25) | Always (part of BDS) |
| Full node cache `(2^(h+1)-1)·n` | 2 KiB (h=5), 64 KiB (h=10), 2 MiB (h=15), 4 MiB (h=16), 64 MiB (h=20), 2 GiB (h=25) | Top HSS trees, top XMSS^MT layers, `h ≤ 15` generally |
| Leaf cache `2^k·n` | 32 KiB at `k=10` | Repeated OTS computation during treehash |
| Cached signed child key | `sig + pub` per level (KiB per level) | HSS; mandatory once signed |

Recommendation: full-tree cache only for `h ≤ 15` or top-level trees;
BDS for active bottom trees; never allocate a 2 GiB cache implicitly. All
budgets are targets to be measured, not claims.

### 5.5 Parallel and vectored tree hashing

Leaves at a level are independent, so tree hashing parallelizes cleanly:

- **SIMD**: 4-lane batches of chain steps, L-tree nodes, and sibling pairs
  (Section 4.2).
- **Threads**: only in host-side tools and the non-approved software signer;
  the `no_std` module stays single-threaded. A worker pool computes leaves
  for the next tree while the current tree signs.
- **Streaming**: compute one level at a time to bound memory
  (`2^i` nodes at level `i`), rather than materializing the whole tree.

No parallel speedup is claimed until measured.

### 5.6 Verification cost

Verification is stateless and cheap relative to signing:

- LMS: per level, `p` chains with an average of `(2^w-1)/2` hashes plus
  `h` tree hashes. Counter-intuitively, larger `w` means more verification
  work (`w=8` is the most expensive to verify, `w=1` the least) while
  shrinking signatures.
- XMSS: `len` chains plus `h` tree hashes plus the L-tree; XMSS^MT repeats
  that at each of `d` layers for a total of `h` tree hashes.
- No state, no secret, no RNG. This is why verification can be an approved
  software service (PQC-STH-002) while signing cannot.

### 5.7 Memory budgets (targets, to be measured)

| Operation | Target |
| --- | --- |
| LMS verify | ≤ 8 KiB stack |
| XMSS verify | ≤ 16 KiB stack |
| BDS sign state | ≤ 16 KiB (`h ≤ 20`), ≤ 32 KiB (`60/12`) |
| HSS sign state | ≤ 128 KiB worst case (signed child keys dominate) |
| Key generation temporary | `O(h·n)` stack plus OTS buffers; independent of `2^h` |

## 6. Platform usage matrix

Columns are support paths, not approval claims. "None known" means no
standard signing API was verified; it is not a proof of absence.

| Platform | Verify (software) | Sign (software, non-approved) | Sign (hardware) | State storage | RNG | Anti-rollback |
| --- | --- | --- | --- | --- | --- | --- |
| Bare metal MCU (no FS) | Yes, small | Dev only, with flash journal | Only with a crypto accelerator/module | Two flash pages + journal; OTP | Hardware TRNG | OTP/eFuse counter |
| Embedded Linux (eMMC/UBI) | Yes | Dev only | Secure element/TPM for key and counter protection; HBS signing only if the element implements it (unverified) | File + `fsync` + rename | `/dev/hwrng` | TPM NV counter or eFuse |
| Android | Yes | Dev only | None known (Keystore has no LMS/XMSS primitive) | App-private file + Keystore-wrapped MAC key | Keystore RNG | StrongBox/Keystore counter support unverified |
| iOS/macOS | Yes | Dev only | None known (Keychain/Secure Enclave expose no LMS/XMSS primitive) | Keychain-protected file | SecRandomCopyBytes | Secure Enclave counter support unverified |
| Windows | Yes | Dev only | None known (CNG/TPM) | File + `FlushFileBuffers`; DPAPI protection | CNG/BCryptGenRandom | TPM NV counter |
| Linux desktop/server | Yes | Dev only | HSM/PKCS#11 (mechanisms unverified) | File + `fsync`; TPM | getrandom | TPM NV counter |
| Server / cloud VM | Yes | Dev only | Network HSM | Remote HSM state | HSM RNG | HSM counter; VM cloning is the hazard |
| Dedicated HSM | Yes | n/a | Yes, in principle (vendor support unverified) | Protected NV | Inside boundary | Hardware counter |

Comparison summary:

- **Software signing** is portable and useful for tests, but it cannot
  satisfy SP 800-208 §8.1 (hardware module, Level 3+, no export). It must
  report `NonApproved` and must never be described as approved.
- **Hardware signing** is the only conforming path, but no platform in this
  matrix has a verified standard LMS/XMSS signing primitive. The plan
  therefore provides the interface and a software reference, and claims no
  silicon.
- **Storage** is the weakest link everywhere: only a hardware counter gives
  rollback resistance. Android/iOS/TPM capabilities must be checked on real
  devices before being relied on (all marked unverified).

## 7. Golden-path plan

### 7.1 Crate and module layout

```text
crates/algos/pqcore-lms/
  src/
    lib.rs        markers, re-exports, StatefulSignature impls
    params.rs     LmOtsParams, LmsTreeParams, SpecLmsParams, size consts
    lmots.rs      chain, checksum, LM-OTS sign/verify
    lms.rs        Merkle tree, root, LMS sign/verify
    hss.rs        HSS levels, keygen, sign, verify
    codec.rs      typecode dispatch, strict parsing
    state.rs      state record, ReservationStore, SoftwareSigner
    kernel.rs     LmsKernel + PortableLmsKernel
  tests/          metadata, codec, lmots, lms, hss, acvp, rfc, state, crash, kernel
  kani/proofs.rs
crates/algos/pqcore-xmss/
  src/
    lib.rs        markers, re-exports
    params.rs     XmssParams, XmssMtParams, OID mapping
    address.rs    32-byte ADRS
    hash.rs       F/H/H_msg/PRF/PRFkeygen domain separation
    wots.rs       WOTS+ chains and keys
    ltree.rs      L-tree
    tree.rs       treehash
    xmss.rs       single-tree sign/verify
    xmssmt.rs     multi-tree sign/verify
    bds.rs        BDS state and update
    fractal.rs    fractal scheduler (feature-gated)
    codec.rs      strict parsing
    state.rs      state record, SoftwareSigner
    kernel.rs     XmssKernel + PortableXmssKernel
  tests/          metadata, address, wots, ltree, tree, xmss, xmssmt, bds, state, crash, kernel
  kani/proofs.rs
crates/simd/pqcore-lms-simd/       # new backend, no unsafe
crates/simd/pqcore-xmss-simd/      # new backend, no unsafe
crates/platform/pqcore-hw-backend/src/{lms.rs,xmss.rs}   # accelerator + signer seam
crates/tools/pqcore-vectors/src/{lms.rs,xmss.rs}          # host-only corpus harness
testdata/lms/                     # ACVP JSON + RFC extraction + README
testdata/xmss/                    # oracle corpus + README
```

The crates stay where they are (`crates/algos/`), since SP 800-208 is
final; promotion to module services is a separate decision and not part of
this plan.

### 7.2 Typed API

```rust
// pqcore-lms
pub struct LmOtsParams { pub n: usize, pub w: u32, pub p: usize, pub ls: u32 }

pub trait LmsParams {
    const LMS_TYPECODE: u32;
    const OTS_TYPECODE: u32;
    const OTS: LmOtsParams;
    const HEIGHT: u32;
}

pub struct LmsPublicKey<const N: usize>([u8; N]);
pub struct HssPublicKey<const N: usize>([u8; N]);
pub struct LmsSignatureRef<'a> { /* parsed view; no allocation */ }
pub struct HssSignatureRef<'a> { /* parsed view */ }

pub struct SoftwareSigner<S: StateStore, R: Rbg> { /* ... */ }

impl<S: StateStore, R: Rbg> SoftwareSigner<S, R> {
    pub fn open(store: S, rbg: R, params: ParamsId) -> Result<Self>;
    pub fn sign(&mut self, message: &[u8], out: &mut [u8]) -> Result<usize>;
}
```

```rust
// pqcore-xmss
pub trait XmssParams {
    const OID: u32;
    const N: usize;
    const HEIGHT: u32;
    const LAYERS: u32;
    const WOTS_LEN: usize;
    const SIG_BYTES: usize;
    const PK_BYTES: usize;
}

pub struct PublicKeyBytes<const N: usize>([u8; N]);
pub struct SignatureBytes<const N: usize>([u8; N]);
pub struct XmssSignatureRef<'a> { /* ... */ }
pub struct XmssMtSignatureRef<'a> { /* ... */ }
```

Design decisions:

- **Parameter markers.** The two registered markers
  (`LmsSha256M32H10`, `XmssSha2_256H10`) keep their registry ids. Full
  specification coverage uses `SpecLmsParams`/`SpecXmssParams` markers that
  carry RFC/SP OIDs but no `AlgId`; adding registry rows is a separate
  decision. This avoids inventing registry ids.
- **Sizes.** Stable Rust cannot use `P::SIG_BYTES` as an array length in a
  generic struct (generic const expressions). Verification therefore takes
  parsed slice views; owned fixed arrays exist only for concrete markers via
  type aliases (for example a 2500-byte XMSS-SHA2_10_256 signature).
- **Strictness.** `as_ref()` on public keys is fine; secret types never
  implement `Debug`, `Eq`, `Index`, or `Copy` (PQC-CT-002). All parsing
  returns typed errors and consumes the whole input.
- **Context.** `StatefulSignature::verify` has no context parameter today.
  SP 800-208 defines no context string; if one is added, it is a standard
  change, not an implementation choice.

### 7.3 Reuse boundaries

| PQCore component | Reused for | New work |
| --- | --- | --- |
| `pqcore-hash` | SHA-256, SHAKE256, HMAC-SHA-256 for state tags | Domain-separation wrappers, 192-bit truncation helpers |
| `pqcore-secret` | `SecretBytes`, volatile zeroization for seeds, WOTS/LM-OTS private values, BDS nodes, state payloads | Secret state container that zeroizes on drop |
| `pqcore-ct` | `eq_bytes` for state tags, masks/selects for exhaustion and index checks | Branchless index carry helpers if needed |
| `pqcore-types` | `ParameterSet`, `StateStore`, `StatefulSignature`, `Error`, `Result` | Nothing in this plan |
| `pqcore-drbg` | `Rbg` for LMS signing randomness and key generation | Nothing |
| `pqcore-hw-backend` | `KernelRepresentation`, accelerator pattern | `lms.rs`, `xmss.rs` modules |
| `pqcore-platform-std` | Host file storage and entropy | Durable `StateStore` implementation with lock + fsync |
| `pqcore-platform-baremetal` | Flash journal, OTP counter interfaces | Wear-aware two-slot journal |

### 7.4 Tests and corpora

Every corpus record runs; no sampling.

| Layer | Plan |
| --- | --- |
| Official LMS ACVP | All five ACVP-Server directories (87 test cases: keyGen 9, sigGen 20, sigGen-SP800-208 42, sigVer 8, sigVer-SP800-208 8), pinned in Section 8 |
| Official LMS RFC vectors | RFC 8554 Appendix F, both two-level HSS test cases, extracted from the pinned RFC text and round-tripped; RFC 9858 Appendix A, all four test cases |
| Official XMSS corpus | **Not located.** No XMSS directory exists in ACVP-Server (full 9475-entry tree checked), none in the ACVP protocol repository, and no CAVP vector link was found on the CSRC pages or in the NIST GitHub organization on 2026-12-21 |
| XMSS oracle corpus | Deterministic vectors generated by the CC0 `XMSS/xmss-reference` implementation for every approved parameter set; pinned with provenance in `testdata/xmss/README.md`; explicitly third-party, not NIST |
| All parameter sets | Metadata and size assertions for all 16 LM-OTS / 20 LMS / 44 XMSS-family sets; sign/verify roundtrip; cross-parameter rejection |
| Negative/tampered | Wrong OID/typecode, nested typecode mismatch, `Nspk != L-1`, `q >= 2^h`, truncated/oversized fields, trailing bytes, zero-length, all-0xFF, bit flips in every field class |
| State negatives | Section 3.7 |
| Crash consistency | Section 3.7 |
| no_std/portability | thumbv7em, riscv32imac, aarch64, wasm32; big-endian s390x behaviour for parsers |
| Miri | Codecs, index arithmetic, state record (not full tree hashing) |
| Valgrind | `memcheck` over full verification paths; ctgrind scenarios (Section 7.6) |
| Fuzz | Section 7.8 |

The ACVP LMS snapshot covers only `n=24` (SHA-256/192) parameter sets in
every group, including the non-SP800-208 revisions (parsed 2026-12-21).
It does not cover SHA-256/256, so RFC 8554 Appendix F and RFC 9858 remain
essential for those sets.

### 7.5 Kani plan

Kani covers bounded integer and state-machine properties only.

| Harness | Property | Bound |
| --- | --- | --- |
| `lmots_digits_in_range` | Every `coef` output is `< 2^w` | symbolic digest bytes |
| `lmots_checksum_no_overflow` | Checksum sum fits `u16` and shift stays in range | all `n,w` pairs |
| `lms_node_number` | `q < 2^h` implies node numbers fit `u32` | `h ≤ 25` |
| `hss_carry_no_overflow` | Per-level `u32` counters carry correctly and stop at exhaustion | `L=2`, `h ≤ 25` |
| `hss_sig_len_checked` | Signature-length arithmetic cannot overflow `usize` | symbolic levels |
| `wots_len_formula` | `len1+len2 = 67` (`n=32`) / `51` (`n=24`) | fixed |
| `xmssmt_index_split` | Layer/tree/leaf split reconstructs the index exactly | `h ≤ 60`, `d ≤ 12` |
| `xmss_index_bytes` | `ceil(h/8)` bytes represent every index | `h ≤ 60` |
| `state_advance_model` | Abstract store: generation strictly increases, stale expected is rejected, no wrap | small model |
| `state_record_roundtrip` | Encode/decode is the identity for valid records; malformed records are rejected without panic | fixed payload bound |
| `bds_decode_bounds` | Arbitrary state bytes cannot cause out-of-bounds access | fixed arrays |

Intractable and not attempted: full Merkle-tree correctness, signature
unforgeability, collision resistance, filesystem durability, side-channel
freedom. `kani/proofs.rs` records why.

### 7.6 Constant-time analysis

What is secret:

| Data | Secret? | Notes |
| --- | --- | --- |
| Static seeds (`SEED`, `S_XMSS`, `SK_PRF`) | **Yes** | Never indexed by a public value in a secret-dependent way |
| OTS/WOTS private chain values | **Yes** | Chain lengths come from the public digest; values must not drive branches or indices |
| BDS/fractal cached nodes | **Yes** (derived from secret seed) | Cache index is derived from the public leaf index |
| Leaf index / state | Integrity-critical, but revealed in every signature (`q`, `idx_sig`) | Branching on it is public-data branching; leaking it early does not by itself recover a key, but state handling must still be race-free |
| Message, public key, signature, `SEED` (XMSS public seed) | No | Verification may be variable-time |

Rules: hash chains use fixed loops; no table lookups indexed by secret; state
tag comparison is `eq_bytes`; exhaustion checks may branch on the index;
zeroization must be volatile and reviewed.

ctgrind scenarios (taint only data documented as secret):

| Scenario | Tainted input | Checks |
| --- | --- | --- |
| `lms-lmots-chain` | LM-OTS private key elements | Fixed chain loop, no secret index |
| `lms-seed-expand` | `SEED` | PRF expansion |
| `lms-treehash` | leaf secret, fixed public index | Node hashing |
| `xmss-wots-chain` | WOTS+ private elements | Fixed chain loop |
| `xmss-prf-keygen` | `S_XMSS` | Keyed hash |
| `xmss-bds-update` | cached nodes and seed, fixed index | No secret-dependent branch in traversal |
| `lms-verify`, `xmss-verify` | none (public data) | Memory safety only, not a secret-taint claim |
| `lms-simd`, `xmss-simd`, `*-hw-software` | kernel inputs | Backend adds no branch |

Callgrind: gate `Ir/Bc/Bi` across secret classes for the chain, PRF,
L-tree, treehash-batch, and backend scenarios at a fixed index. Record but do
not gate full signing and key generation (BDS scheduling depends on the
index) and verification (public).

Disassembly review (x86_64, aarch64, thumbv7em, riscv32imac) targets:
secret-indexed loads in BDS/auth-path code, branches on hash bytes, variable
loop counts in chain code, division/remainder on secrets, and whether
zeroization survives optimization. Equal counts and clean disassembly are
dynamic/static evidence for sampled inputs, not proofs.

No constant-time claim is made. BDS is index-dependent by nature, and index
confidentiality is not a security goal after signature release.

### 7.7 Valgrind and Miri

- Valgrind `memcheck`: full LMS/XMSS verification over the corpus, plus
  signing of small trees; look for uninitialized reads and invalid accesses.
- ctgrind: scenarios above, debug and release.
- Miri: codecs, index arithmetic, state-record encode/decode, address
  encoding, and tiny-tree hashing (`h=2`); excluded: full parameter sets,
  BDS over real trees, file I/O (use an in-memory `StateStore`).

### 7.8 Fuzz targets

- `lms_verify(public_key, message, signature)`
- `hss_verify(...)` (level parsing is the interesting part)
- `lms_public_key_decode`, `lms_signature_decode`
- `xmss_verify`, `xmssmt_verify`
- `xmss_public_key_decode`, `xmss_signature_decode`
- `state_record_decode` (must reject arbitrary bytes without panic)
- `lmots_digit_index` / `wots_chain_step` bounds

Bounded campaigns (for example ten minutes each locally); no unbounded run
is claimed.

### 7.9 Benchmark methodology

Use `verification/bench` with its Callgrind window toggle.

Deterministic cases (`Ir`, `Bc`, `Bi`, `Ir/op`):

- `lms-keygen-*`, `lms-sign-*`, `lms-verify-*` for representative sets;
- `hss-sign-L2`, `hss-verify-L2`, and an `L=8` parse case;
- `xmss-keygen/sign/verify` for `10/256`, `20/256`, `20/192`;
- `xmssmt-*` for `20/2`, `40/8`, `60/12`;
- kernel cases: `lmots-chain`, `wots-chain`, `ltree`, `treehash-batch`;
- backend cases: portable vs SIMD vs hardware-software, same inputs and
  repetitions.

Wall clock: release build, warmup, at least 25 batches, median with a
distribution-free 95% interval. Shared host, informational only; **no
wall-clock result gates CI**. No numbers are recorded in this plan.

### 7.10 Milestones

| Milestone | Exit criteria |
| --- | --- |
| M0 Scaffold | Parameter metadata and size formulas for every approved set; strict codecs; existing markers unchanged; registry untouched; typed `Unsupported` still honest |
| M1 Verify | LMS/HSS and XMSS/XMSS^MT verification for all approved sets; ACVP sigVer and RFC 8554 Appendix F pass; negative/tampered tests; no state involved |
| M2 Sign + state | Software keygen/sign (non-approved); durable two-slot journal; reservation typestate; crash-consistency and reuse tests (Section 3.7); full LMS ACVP corpus; XMSS oracle corpus pinned |
| M3 Backend | Kernel traits, portable kernels, SIMD crates, bit-identical differential tests, Callgrind record in `docs/BENCHMARKS.md` |
| M4 Hardware boundary | `pqcore_hw_backend::{lms,xmss}` with Plain support, Masked rejection, software accelerator and hardware-signer reference; counter/RNG/key-store interfaces; no hardware claim |
| M5 CT evidence | ctgrind scenarios pass; gated Callgrind counts identical; multi-target disassembly review recorded; `VARIABLE-TIME.md` updated for BDS scheduling and public-index branching |
| M6 Docs and promotion decision | Results recorded, evidence map in `docs/TESTING.md`, BDS/fractal comparison recorded, registry decision deferred unless external evidence exists |

### 7.11 Risks and open questions

**Risks**

1. **State reuse is catastrophic and cannot be fully solved in software.**
   Mitigation: reserve-before-sign, two-slot journal, hardware counter seam,
   adversarial crash tests. Residual risk documented.
2. **No official XMSS corpus.** Mitigation: CC0 reference oracle corpus,
   cross-implementation differential tests, strict structural tests.
3. **Software signing is not SP 800-208-conforming for approval.** It is a
   development feature only and must report `NonApproved`.
4. **Parameter explosion.** 16 LM-OTS sets, 20 LMS trees, up to 8 HSS levels,
   12 XMSS and 32 XMSS^MT sets. Mitigation: const-generic metadata and one
   engine; tests enumerate the table.
5. **Key generation at `h=20/25` is expensive.** Full-tree cache at `h=25`
   is 2 GiB; mitigation is BDS/HSS and documented infeasibility.
6. **BDS is index-dependent.** Traversal timing follows the public index;
   this must be documented rather than hidden.
7. **Registry modelling.** Two representative rows cannot express all sets;
   expanding them is a separate registry decision.
8. **Platform claims are unverified.** Keystore/Keychain/TPM/HSM capabilities
   must be checked on real hardware.

**Open questions**

- Will NIST publish XMSS ACVP vectors, or is XMSS tested only by CAVP
  interviews/reference implementations?
- What exactly will the SP 800-208 revision allow for export, import, and
  transfer, and under which controls?
- Which HSS level configurations and parameter sets deserve registry rows,
  and how should LM-OTS be encoded in a row name?
- Which PKCS#11 mechanisms, if any, expose HSS/XMSS signing and state
  (unverified in this session)?
- Which Android/iOS/TPM facilities provide a usable monotonic counter
  (unverified)?
- What BDS `k` and traversal policy is the default for each parameter set
  after measurement?

## 8. Pinned references

All hashes were computed on 2026-12-21 from files fetched in this session.
The web-search tool was unavailable (payment error), so sources were reached
by direct URL only; absence statements are limited to the locations checked.
RFC and NIST documents can be revised; re-pin before importing a corpus.

```text
RFC 8554 (LMS/HSS)
  https://www.rfc-editor.org/rfc/rfc8554.txt
  sha256 d5bfdbd457dfe7bc5f67cc1f62482999c2f55bf8033f2af56da323f2ffc2c055
  contains Appendix F test cases 1 and 2
RFC 8391 (XMSS/XMSS^MT)
  https://www.rfc-editor.org/rfc/rfc8391.txt
  sha256 1c9af7d63cd9ba38f6be8c72bb91f56d83fcce8e158c6da89782df727130106e
RFC 9858 (additional HSS/LMS parameter sets)
  https://www.rfc-editor.org/rfc/rfc9858.txt
  sha256 87562eee1657467b218c448c608e4605aa1149583e4f2fbf6f3fedfbd000360d
  contains Appendix A test cases A.1-A.4
RFC 10033 (state and backup management)
  https://www.rfc-editor.org/rfc/rfc10033.txt
  sha256 864a986a59bd7621ad227f304960e0e9fe251c1ad3bd6879e06940fc211538eb
NIST SP 800-208
  https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-208.pdf
  sha256 9ac6bee3da878e883874847b40f80d2265d6268385d8201f866581437533465f
  (October 2020, 59 pages; DOI 10.6028/NIST.SP.800-208)
FIPS 186-5
  https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.186-5.pdf
  sha256 fbb9c7c2ba442f03c57b63b43c888311903c9d0f29f89b06efdebd9b619140c5
  (contains no LMS/XMSS/800-208 text; SP 800-208 is the supplement)
IANA LMS registry
  https://www.iana.org/assignments/leighton-micali-signatures
  sha256 ab1d30d4423140d190b6e6b7e3851d85a544404e83d55d509f59db02114834ca
  (live page; hash of 2026-12-21 snapshot)
IANA XMSS registry
  https://www.iana.org/assignments/xmss-extended-hash-based-signatures
  sha256 3c7b9cd7d15ed7915c8cd34867c3400aa2117052d5788c01dd16b470c5ba8af9
  (live page; hash of 2026-12-21 snapshot)
NIST stateful HBS project page
  https://csrc.nist.gov/projects/stateful-hash-based-signatures
  (no file pin; fetched 2026-12-21; states that SP 800-208 supplements
  FIPS 186 and that an export-enabling revision is in progress)
```

ACVP LMS corpus: repository `usnistgov/ACVP-Server`, commit
`c719d09ba78c58c8a2083f0967c23fafb2e088bc` (2026-12-01,
`RELEASE/v1.1.0.44`). URL pattern:
`https://raw.githubusercontent.com/usnistgov/ACVP-Server/<commit>/gen-val/json-files/<dir>/<file>`.
All files below were fetched from `master` at that commit.

```text
# sha256                                                            file
fda6cbdc498bda9af70b73ab27be42136b9ddbfcbc76e9792576df78b88cfb7e  LMS-keyGen-1.0/expectedResults.json
41dd7cbb0d300282b57cfc3f3eeb9a4709feb6a17fa60f21713d5609531aefeb  LMS-keyGen-1.0/internalProjection.json
0573a969d942cbe229731cee4904dacffa27314632f87ed04afd35f10ae042ce  LMS-keyGen-1.0/prompt.json
1eadb0dc60ae437ed9e80deb044a790df84e55bc89fbb05f34b724c8d480eca2  LMS-keyGen-1.0/registration.json
f23c30b5f82f4123e2a09d8d3ec317b2e84262dc0e95565765d1812931279f40  LMS-keyGen-1.0/validation.json
2c537ffb54a2d510a7903bbf00816fbfccc3ae149466eee4005a4e0b7009d586  LMS-sigGen-1.0/expectedResults.json
32c6d19ce7af41eac61f2cb005c63a2eaaf5bbed2d6942954e23cece4bc2cbdc  LMS-sigGen-1.0/internalProjection.json
cabf6f7bdee3b4dfd320d671038f3c7668ee4121ca89a91b2707fb21d829caeb  LMS-sigGen-1.0/prompt.json
4f625cdedae1318f28f83623d3b38651968612697206b0950383c0f94e09563e  LMS-sigGen-1.0/registration.json
299b62799697468a75d3736bd699895c17479dac6dc74bb2763a191ae0eb4113  LMS-sigGen-1.0/validation.json
8b846bfaf99a7e663a466696aae670394041b2c6b5b4a7e4bfe288e3b28866fc  LMS-sigGen-SP800-208/expectedResults.json
10c3cd4be12a8cf58bf4c3e2cf63b61b88688e7e7a9892eda01373538227968e  LMS-sigGen-SP800-208/internalProjection.json
531b0edaa5eb06454f56530e279da03cac076ef6806c27b908ff8788daab5f2b  LMS-sigGen-SP800-208/prompt.json
7ffecca66ee1b575b2b2545c97337d93958d4dd7abc520aef59aeb5f9d591571  LMS-sigGen-SP800-208/registration.json
893f552563fb9f12dbbba882d5f5e2dd12266a72ba00249728777ed10eb61288  LMS-sigGen-SP800-208/validation.json
de2887c62dfa4bb9c4d706306e72dbf4794a5dd14e3388f32605f5f1c6cd4df1  LMS-sigVer-1.0/expectedResults.json
298bf08f3dab576483b731dc58a4feab18b93e1e741bc6192133285962cf77dd  LMS-sigVer-1.0/internalProjection.json
5a99355c7524c08a6116be6583eb00e2cc12f903d1a810613c736900a56eb43d  LMS-sigVer-1.0/prompt.json
b0b5a1a0ad3fdd2ed0c8da7fb326e2ddda3651dbcc52f43b7082aa29035bf162  LMS-sigVer-1.0/registration.json
4731a08869e14723cdffd35545789132e5018e9261c57416bad753d92cd22f8e  LMS-sigVer-1.0/validation.json
3bff3e961e8e9bbdeca8d4e2428ac2fd162f95d3b5f76837a761b7b4424bbb7a  LMS-sigVer-SP800-208/expectedResults.json
015bb30cb60d4fb24bc69d0cb074965c5fd10d1c70b01d09a5914d4947e2dedf  LMS-sigVer-SP800-208/internalProjection.json
eaa38d203490458871dac8dfc31cf9f2b8938a22654681261ea6783abc9704ff  LMS-sigVer-SP800-208/prompt.json
461ad5aaf79639f723e658f516a12efca2fb705b5e048a949c543db7729477fa  LMS-sigVer-SP800-208/registration.json
4731a08869e14723cdffd35545789132e5018e9261c57416bad753d92cd22f8e  LMS-sigVer-SP800-208/validation.json
```

Corpus notes: `LMS-sigGen-1.0` and `LMS-sigGen-SP800-208` have
`isSample: true`; the others have `isSample: false`. All groups in this
snapshot use `n=24` parameter sets. They are ACVP-style prompt/expected
pairs, not a NIST ACVP session transcript or a validation claim.

XMSS: no NIST corpus located at the URLs checked above. Candidate oracle:
`https://github.com/XMSS/xmss-reference` (CC0 1.0, README pinned:
`a26e60f29d3765af5707a498254b4e185d3fa23e5c60bc7c777f9b4ea3a9753d`), whose
`test/vectors.c` generates intermediate vectors at run time rather than
shipping fixed expected files. Any imported corpus must be generated,
pinned, and labeled third-party in `testdata/xmss/README.md`.
