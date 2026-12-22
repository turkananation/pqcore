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
| Crates today | `crates/algos/pqcore-lms`, `crates/algos/pqcore-xmss` (implemented; verification is the approved-software-service candidate, software keygen/signing is a non-approved development feature) |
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
registry (pinned in Section 10). Naming caveat: RFC 8391's `XMSS-SHAKE_*`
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

Reserving *before* signing is stronger than the SP 800-208 §8.1 minimum
(which requires the increment to be durable before export, not necessarily
before the computation): a crash burns an index but can never reuse one. On
restart the loader takes the maximum valid record; if the counter is ahead of
the record, it burns indices until the record catches up. It never rolls the
counter back.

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
  device's state. Time-window or pre-assigned-index schemes are designed to
  establish that by waiting for the next window, under the timekeeping
  assumptions of RFC 10033 §5.7-5.8; they are documented as operational
  options, not implemented in v1.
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
    /// Durably reserve the next index for a pqcore-abi reservation token.
    fn reserve(&mut self, token: &ReservationToken) -> Result<ReservedIndex>;
    /// Sign with a reservation and release the signature.
    fn release(&mut self, index: ReservedIndex,
               message: &[u8], out: &mut Self::Signature) -> Result<()>;
}
```

The typestate makes "sign without reservation" unrepresentable, and the token
binds the reservation to the authority's key, epoch, and journal generation: a
replayed or skipped token is rejected before the index advances. Software and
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
| Official LMS ACVP | All five ACVP-Server directories (87 test cases: keyGen 9, sigGen 20, sigGen-SP800-208 42, sigVer 8, sigVer-SP800-208 8), pinned in Section 10 |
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
| M2 Sign + state | Software keygen/sign (non-approved); durable two-slot journal; reservation typestate; crash injection at every commit point CP0-CP9 (Section 8.10); counter fault-model tests (Section 9.7); full LMS ACVP corpus; XMSS oracle corpus pinned |
| M3 Backend | Kernel traits, portable kernels, SIMD crates, bit-identical differential tests, Callgrind record in `docs/BENCHMARKS.md` |
| M4 Hardware boundary | `pqcore_hw_backend::{lms,xmss}` with Plain support, Masked rejection, software accelerator and hardware-signer reference; counter/RNG/key-store interfaces; masking analysis (Section 9.6); no hardware claim |
| M5 CT evidence | ctgrind scenarios pass; gated Callgrind counts identical; multi-target disassembly review recorded; `VARIABLE-TIME.md` updated for BDS scheduling and public-index branching; Sections 8.11 and 9.10 evidence matrices filled with pass/fail/no-evidence; TVLA recorded as requiring hardware |
| M6 Docs and promotion decision | Results recorded, evidence map in `docs/TESTING.md`, BDS/fractal comparison recorded, declared non-claims reviewed, registry decision deferred unless external evidence exists |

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

## 8. One-time-key reuse prevention: designs, failure modes, and evidence

Section 3 defines the state model and invariants. This section expands the
concrete designs, what each one actually prevents, how each one fails, and
which tests establish the guarantee. It is the first-class treatment of the
only failure in these schemes that is catastrophic and unrecoverable.

### 8.1 Guarantee statement and fault model

**Guarantee (software fault model FM-SW).** For a signing-key instance owned
by exactly one device identity at a time, whose storage obeys the durability
contract in Section 8.2, every released signature has a distinct OTS index.
Released indices are strictly increasing in lexicographic HSS order (level 0
most significant) and strictly increasing as a single integer for
XMSS/XMSS^MT.

FM-SW includes:

- process termination or power loss at any instruction boundary;
- a storage operation that takes effect fully, not at all, or as a torn
  sector;
- a hardware monotonic counter that may be ahead of, but never behind, its
  last durably observed value;
- adversarial restoration of an older journal slot, which the counter must
  catch;
- one writer per key, enforced by a lock the platform honors.

FM-SW excludes:

- a counter that can be rolled back or faulted to a lower value without
  detection (Section 9.7);
- cloning of the device identity together with its counter;
- a compromised OS that can rewrite process memory or intercept syscalls;
- storage that silently returns wrong data (the tag converts that into a
  detected failure, not a reuse);
- hardware fault injection, power/EM side channels, and malicious
  compilers (Section 9).

This is a **fault-model guarantee, not an absolute guarantee**. It is
established by an abstract-machine proof on a bounded model, fault injection
at every commit point, torn-write sweeps, and platform review - not by a
proof of the implementation or of the hardware.

### 8.2 Reserve-before-sign with a two-slot HMAC-tagged journal

Record layout and commit order are in Section 3.4. The two-slot design is
justified as follows:

- After provisioning, at any moment at least one slot holds a valid record,
  because a new record is always written over the *older* slot and the tag
  rejects torn or partially written content.
- A signature is released only after the new record is durable (and the
  counter is at least as high). The typestate `ReservedIndex` has no public
  constructor and is consumed by `sign_reserved`, so "sign without
  reservation" cannot be expressed in the API.
- The loader takes the maximum valid `(counter floor, generation)`. It never
  takes a lower one.

**Failure modes:**

| Failure | Effect | Detection | Outcome |
| --- | --- | --- | --- |
| Torn write of the active slot | Slot tag invalid | Tag check | Fall back to the other slot; no signature was released, so reusing the uncommitted index is safe (the implementation may burn it for simplicity) |
| Both slots unwritable (full, read-only, EIO) | No reservation possible | Write error | Fail closed; no signature |
| Both slots invalid | Key state lost | Tag check | Fail closed; operator recovery only, never "start over" |
| Storage silently returns stale slot | Old generation | Counter floor | Counter forces indices forward, or fail closed |
| Storage restored from backup | Old generation | Counter floor | Indices burned forward; with no counter, out of FM |
| Tag key lost | No record authenticates | Tag check | Fail closed; key unusable (availability loss, not reuse) |
| Disk cache lies about durability | Reservation not durable | `fsync` return plus counter | Out of FM if the platform lies; documented |

The tag gives integrity, not rollback resistance. Only the counter (Section
8.3) or an external witness does that.

### 8.3 Monotonic anti-rollback counter

The counter is a **floor**, not the primary index: `effective = max(journal,
counter-derived)`. It must never be read as a lower value than previously
observed.

| Event | Journal | Counter | Behavior |
| --- | --- | --- | --- |
| Normal | i | i | Sign i, advance both |
| Crash after journal | i+1 | i | Counter advanced to i+1 on open; sign i+1 |
| Crash after counter | i | i+1 | Burn forward to i+1; sign i+1 |
| Counter reset (fault or attack) | i | 0 | Journal wins; no reuse |
| Counter stuck | i | k < i | Journal wins; no reuse, but rollback resistance is now journal-only and must be reported |
| Counter jumps ahead | i | i+delta | Burn delta indices; availability loss |
| Counter read error | i | ? | Fail closed |
| Counter and journal rolled back together | j < i | j | **Reuse possible** - out of FM unless the counter lives in a separate security domain (TPM, secure element, OTP) that rejects the rollback |
| Counter increment torn (OTP) | i | between values | Conservative read: any programmed bit counts; on ambiguity fail closed |

The rollback row is why a counter in the same flash/disk as the journal is
not anti-rollback: a restore resets both. The counter must be in a component
the restore cannot reach.

### 8.4 Secure-element and OTP/eFuse storage

- **Secure element or secure hardware** (ATECC, SE050, TPM, StrongBox,
  Secure Enclave): holds the counter and optionally wraps the state-MAC key.
  Strengths: the secret and counter do not leave the boundary, and cloning is
  prevented *only if* the key is non-exportable and the part has no backup or
  duplication path. Fails when the vendor API is buggy, the part is replaced
  or reset, or the element is lost (no backup possible under SP 800-208's
  export restriction). Trust in the vendor is a stated assumption.
- **OTP/eFuse**: write-once monotonic counter, ideal against rollback.
  Fails on wear-out (limited updates), torn programming, read disturb, and
  fault injection. Bit values must be read conservatively (any doubt means a
  higher count). It is not a general state store: only the floor belongs
  there.

Neither is claimed to be available on any platform in Section 6; all such
claims are unverified until exercised on real hardware.

### 8.5 Filesystem storage

| Platform | Durability sequence | Notes |
| --- | --- | --- |
| POSIX (Linux, macOS) | `open` + `flock`/`fcntl`, `pwrite`, `fsync`/`fdatasync`, `fsync` the directory | NFS and most network filesystems are **not supported** (lock and durability semantics differ) |
| Windows | `CreateFile` without sharing, `WriteFile`, `FlushFileBuffers`, `MoveFileEx`/`ReplaceFile` | Directory durability differs from POSIX and must be tested |
| Flash journal (bare metal) | erase, program, verify, continuous read-back | Two sectors minimum plus bad-block handling; power loss during erase = fail closed |
| External drive / USB | same as POSIX | Write-cache lies are a real failure mode; `fsync` failure is fatal |

Failure modes: fsync error ignored, ENOSPC, torn sectors, filesystem repair
dropping the state file, snapshot rollback, backup restore, and copies of the
file to another machine. The journal tag plus counter handle the last two
only when the counter is external.

### 8.6 Mobile keystore storage

- **Android**: app-private file for the journal; an HMAC key in Keystore
  (TEE or StrongBox) for the tag. Keystore has no LMS/XMSS signing primitive
  (verified as "none known", not proved absent). Cloud/adb backup must
  exclude the journal; StrongBox rollback protection is **unverified**.
- **iOS/macOS**: Keychain-protected journal with
  `kSecAttrAccessibleWhenUnlockedThisDeviceOnly`, backup exclusion, and a
  Keychain-held tag key. No LMS/XMSS primitive is exposed. Device-to-device
  migration and iCloud restore are the rollback hazard.
- Neither platform has a verified monotonic counter usable for this purpose
  as of 2026-12-21. Until tested on real devices, the plan treats mobile
  storage as integrity-protected but not rollback-resistant.

### 8.7 Multi-process locking

Required properties: exclusivity, crash release, no fork inheritance hazard,
and a stale-lock policy.

- Use `flock`/`fcntl` on POSIX and `LockFileEx` on Windows, held for the
  entire reserve-sign-release transaction.
- Record PID, process start time, and boot id in the lock file. A lock whose
  owner no longer exists is stale; recovery requires an explicit operator
  action, never silent takeover.
- Detect `fork`: the child sees a changed PID and must fail before
  reserving. Inherited descriptors must not keep a signing capability.
- Unsupported: NFS, container filesystems with unreliable locks, and
  shared-memory coordination without a kernel lock.

### 8.8 Multi-device fencing and provisioning

Three conforming patterns, none of which copies a stateful key:

1. **Static partition (sectorization, RFC 10033 §5.3).** Each device owns a
   disjoint subtree range. The public root commits to all sectors; each
   device stores its path to the root at provisioning. No coordination, but
   each sector is a separate availability domain.
2. **Distributed multi-tree (SP 800-208 §7).** A root device signs child-tree
   roots exactly once; child devices sign messages. Combining produces one
   valid multi-tree signature. The root is a single point of failure and all
   child roots should be minted up front.
3. **Fencing token.** A coordinator issues monotonically increasing epoch
   leases; storage rejects a writer whose epoch is lower. Fails if the
   coordinator rolls back, the lease is replayed, or the device identity is
   cloned.

Provisioning: generate the key on the target, export only the public key,
record the device identity and parameter set in an inventory, require
attestation where available, and never install the same seed on two devices.
A cloned identity plus counter defeats FM-SW; attestation or hardware
identity binding is the only mitigation.

### 8.9 Backup, restore, and disaster recovery

Restoring an old backup is an index-reuse attack performed by an operator.
Rules:

- **R1**: never restore into service below the highest counter ever observed.
- **R2**: a restore consumes a fresh device identity and either advances past
  the backup or waits out a time window that, under the RFC 10033 §5.8
  assumptions, ensures the old device cannot sign.
- **R3**: destroy or quarantine the source device before the restore.
- **R4**: rehearse restores, verify the public key and index, and record the
  outcome.

Preferred DR tiers: hot standby by sectorization or distributed trees; warm
standby with pre-signed child keys; cold recovery by seed backup with
irreversible deletion (RFC 10033 §6) plus a waiting window. No tier is
claimed safe without the counter or the waiting window.

### 8.10 Crash injection at every commit point

The failure model is a child process killed at a named commit point, with
storage either untouched, fully written, or torn.

| Commit point | Durable state | Signature released | Reuse possible | Required restart behavior |
| --- | --- | --- | --- | --- |
| CP0 before lock | old | no | no | Retry |
| CP1 after lock, before read | old | no | no | Retry |
| CP2 after validation, before write | old | no | no | Retry |
| CP3 during slot write (torn) | old (new invalid) | no | no | Fall back; burn nothing |
| CP4 after write, before sync | old or new | no | no | Take max valid; if new, burn index |
| CP5 after sync | new | no | no | Burn index, continue |
| CP6 after counter advance | new + counter | no | no | Burn index, continue |
| CP7 during signature computation | new + counter | no | no | Zeroize partial output, burn index |
| CP8 after signature, before release | new + counter | no | no | Discard signature, burn index |
| CP9 after release | new + counter | yes | no | Normal |

No row permits a released signature without a preceding durable reservation.
The test suite injects each row, reopens the signer, repeats until
exhaustion, and checks a ledger of released signatures for duplicates.

### 8.11 Invariants and the test matrix

The invariants ST-1..ST-7 are in Section 3.2. Their evidence:

| Invariant | Model test | Fault injection | Kani |
| --- | --- | --- | --- |
| ST-1 reservation never returned to the pool | ledger check | CP3-CP8 | `state_advance_model` |
| ST-2 release implies durable | ledger + reopen | CP4-CP9 | `state_advance_model` |
| ST-3 no durable decrease | restore/rollback scenarios | counter reset/stuck/ahead | `state_advance_model` |
| ST-4 single writer | two-process test | fork test | - |
| ST-5 exhaustion, no wrap | exhaust every level | torn counter | `hss_carry_no_overflow` |
| ST-6 device binding | copied-state test | - | `state_record_roundtrip` |
| ST-7 failure burns, never reuses | random crash traces | CP3-CP8 | `state_advance_model` |

The bounded model proof will use a small tree (`h=3`, eight leaves), an
abstract two-slot store, and a nondeterministic crash at every step. Kani is
to prove monotonicity and uniqueness for that model. It does not prove the
filesystem, the hardware counter, or the real key schedule.

### 8.12 Failure-mode summary and residual risk

| Design | Prevents | Fails when | Residual |
| --- | --- | --- | --- |
| Reserve-before-sign + journal | crash reuse | storage lies or is rolled back | Rollback needs a counter |
| HW monotonic counter | rollback | counter faulted or reset | Physical FI outside FM-SW |
| OTP/eFuse | rollback | wear, torn bits | Limited updates |
| Secure element | cloning, rollback | vendor bug, loss/reset | Vendor trust; no backup |
| Filesystem | durability | cache lies, restore, snapshot | Operator and platform |
| Mobile keystore | key extraction | backup/restore, clone | Platform unverified |
| Locking | concurrent writers | fork, NFS, stale lock | Distributed systems |
| Fencing/partition | multi-device | cloned identity, lease rollback | Provisioning ceremony |
| Backup/restore | disaster | stale restore | Counter or waiting window |

Residual risk is stated, not mitigated away: without a hardware counter in a
separate security domain, an attacker who can roll back storage can force
index reuse.

## 9. Side-channel and leakage assurance

### 9.1 Claim boundary

**No implementation can be claimed to "never leak".** Every physical
implementation leaks something; the only meaningful questions are what was
measured, what was modeled, and what is declared out of scope. The
deliverable of this work is **documented evidence plus explicit non-claims**,
not a promise of side-channel resistance. Today there is no side-channel
evidence for LMS/XMSS in this repository and no claim of any kind.

### 9.2 Source-level rules and secret types

| Rule | Enforcement |
| --- | --- |
| No branch, index, or early return on secret data | Code review, ctgrind, disassembly |
| Fixed loop bounds for secret operations | Code review, Callgrind |
| No division or remainder on secrets | Review; reject in disassembly |
| Secret values live in `pqcore-secret` types | Type system |
| No `Debug`, `Eq`, `Index`, `Copy` on secret types | Type system (PQC-CT-002) |
| Comparisons through `pqcore-ct::eq_bytes` | Review |
| Zeroize every secret buffer on every exit path | Review, volatile writes, tests |
| No secret in logs, errors, or panic messages | Review |
| Hash primitives only from `pqcore-hash` | Dependency policy |
| Chain lengths derive from the public digest | Design |
| Index/state is public after release but integrity-critical | State tests (Section 8) |

Secret classification: seeds (`SEED`, `S_XMSS`, `SK_PRF`), OTS/WOTS private
values, BDS/fractal cached nodes, and the state payload are secret. The leaf
index, message, public key, public seed (`SEED` in an XMSS public key), and
signature are public. The state tag key is secret; the tag comparison is
constant-time.

### 9.3 ctgrind taint scenarios

Expanded from Section 7.6. Each scenario taints only documented-secret data;
tainting the index would fail by design because BDS scheduling branches on
it, and a scenario that fails by design proves nothing.

| Scenario | Tainted input | Expected evidence |
| --- | --- | --- |
| `lms-lmots-chain` | LM-OTS private elements | Fixed chain loop, no secret index |
| `lms-seed-expand` | LMS `SEED` | Fixed-length PRF expansion |
| `lms-treehash` | leaf secret, fixed public index | Node hashing |
| `lms-keygen-seed` | key-generation seed | Keygen does not branch on it |
| `xmss-wots-chain` | WOTS+ private elements | Fixed chain loop |
| `xmss-prf-keygen` | `S_XMSS` | Keyed hash only |
| `xmss-ltree` | WOTS+ public values derived from secrets | Fixed compression |
| `xmss-bds-update` | cached nodes and seed, fixed index | No branch on node values |
| `xmss-keygen-seed` | key-generation seed | Fixed treehash |
| `state-tag-compare` | tag bytes | `eq_bytes` only |
| `lms-verify`, `xmss-verify` | none (public) | Memory safety, not a taint claim |
| `lms-simd`, `xmss-simd`, `*-hw-software` | kernel inputs | Backend adds no branch |

### 9.4 Gated Callgrind comparisons

Method: run the same binary and input length with two or more secret classes
(for example all-zero, all-0xFF, and random OTS elements or seeds), at a
fixed index and message, inside the `verification/bench` collection window.
Compare `Ir`, `Bc`, and `Bi`.

- **Gated**: chain batches, PRF, L-tree, treehash batches, SIMD and
  hardware-software kernels, and state tag comparison.
- **Recorded, not gated**: full signing and key generation (BDS scheduling is
  index-dependent), verification (public data), and any scenario with a
  documented data-dependent path.
- Each case is run repeatedly to confirm the counts are deterministic.

Equal counts are dynamic evidence for the sampled inputs. They do not rule
out a data-dependent branch that happens to take the same path, nor do they
model cache misses, branch misprediction, or execution latency.

### 9.5 Multi-target disassembly review

Targets: x86_64, aarch64, thumbv7em, riscv32imac, through
`scripts/ct-disasm.sh` and `verification/ct-cross`, with the LMS/XMSS crates
added to the filter set. The review records, per function:

- conditional jumps whose condition depends on hash bytes or secret-derived
  values;
- table loads indexed by secret data;
- division/remainder instructions;
- loop counters whose bound depends on a secret;
- whether zeroization survived optimization (check for elided stores);
- whether `memcpy`/`memset` were introduced for secret buffers.

The review record is static evidence for one commit and toolchain. It is not
a proof.

### 9.6 Masking analysis

**What a masked LMS/XMSS would actually require:**

1. Masked hash cores: SHA-256 needs masked modular adders and message-schedule
   gadgets; Keccak needs a masked chi (the only non-linear step), i.e. a
   proven masked AND gadget with fresh randomness. HMAC for the state tag
   would need the same treatment.
2. Masked LM-OTS/WOTS chains: chain values shared, chain lengths public,
   keyed hash with a secret key shared.
3. Masked tree hashing and BDS nodes: parent index public, node values
   shared.
4. A masked state record and tag-key handling, with fresh randomness per
   gadget and an RNG inside the module boundary.
5. A composition argument at gadget level, then leakage evaluation on real
   hardware (Section 9.9), likely higher-order given hash non-linearities.

**Why `Masked` is rejected today:** no masked datapath exists, no gadget-level
proof exists, and no leakage evaluation exists. `KernelRepresentation::Masked`
is a reserved seam that returns `Unsupported`. A function that rejects
`Masked` is **not** a masked implementation, must never be described as one,
and must never report a masked service indicator. Masking hash-based
signatures is a research project, not a porting task.

### 9.7 Fault-injection analysis of the state counter

The counter is the anti-rollback root, so it is the highest-value fault
target.

| Fault | Effect | Result without countermeasure | Countermeasure |
| --- | --- | --- | --- |
| Skip increment | Counter behind journal | No reuse (journal wins); rollback protection weakened | Journal max, read-back |
| Double increment | Counter ahead | Burned indices (availability) | Plausibility bound, alarm |
| Reset to zero | Counter behind | No reuse unless journal also rolled back | Journal max; external counter domain |
| Bit flip to lower value | Counter behind | As above | Redundant copies, range check |
| Bypass comparison | Sign with stale index | **Reuse** | Independent comparison, attestation |
| Glitch during commit | Journal/counter disagree | Burn or fail closed | Ordering, read-back, fail closed |
| Roll back counter and journal together | Full rollback | **Reuse** | Counter in a separate security domain |

Software can make disagreement fail closed and can keep the counter as a
floor. It cannot detect a physically induced fault without hardware
countermeasures (redundancy, sensors, secure element). No fault-injection
resistance is claimed; the physical evaluation belongs to the hardware
module's FIPS 140-3 validation.

### 9.8 Cache, branch-predictor, and microarchitectural limits

What this plan does **not** model: caches, branch predictors, speculation,
SMT co-residency, DVFS, DRAM effects, power, EM, temperature, and timing
across microarchitectures.

What can at least be reasoned about:

- Hash computations use fixed code and public constant tables; SHA-256's
  message schedule has no secret-indexed lookup, and Keccak's lane accesses
  are fixed.
- WOTS/LM-OTS chain loop counts come from the public message digest.
- BDS/auth-path accesses depend on the leaf index, which is public after the
  signature is released; leaking it earlier does not by itself recover a key.
- Secret-dependent memory accesses are supposed to be absent, but this is
  reviewed, not proved, and the compiler may transform code.

Residual: a co-resident attacker may observe cache-set or predictor state. If
all secret-dependent control flow is truly removed, those observations are
bounded to public data; no formal claim is made that this holds.

### 9.9 TVLA-style measurement plan (requires real hardware)

TVLA (Test Vector Leakage Assessment) compares power or EM traces for a
fixed input set against a random input set and computes Welch's t statistic
per sample point. The commonly used first-order threshold is `|t| > 4.5`.
A passing test is **not** a proof of security; a failing test is useful
evidence of leakage.

Plan, only executable on real hardware:

- **Targets**: a board or HSM implementing LMS/XMSS signing with a probe
  point, or a certified laboratory.
- **Datasets**: fixed-vs-random OTS/WOTS key elements, fixed-vs-random seeds,
  and fixed-vs-random messages as a control.
- **Capture**: oscilloscope or EM probe, aligned traces, trigger around the
  signing operation, multiple devices.
- **Analysis**: first-order and, for masking, higher-order t-tests;
  non-specific fixed-vs-random as the primary test, specific tests for
  intermediate values as secondary.
- **Trace count**: chosen by a power analysis on the target, not invented
  here; first-order evaluations typically need on the order of `10^4` to
  `10^6` traces, and the exact number must be justified by measurements.
- **Negative control**: a deliberately unprotected reference build must fail,
  demonstrating that the setup can detect leakage.
- **Gate**: no "pass" result is accepted without the negative control, the
  trace-count justification, and a recorded device/toolchain.

No hardware measurement exists in this repository. The informational Welch
t harness in `verification/ct` measures timing noise only; it is not TVLA and
is not a side-channel evaluation. Until real traces exist, the TVLA status is
**no evidence**, not "passed".

### 9.10 Evidence matrix and declared non-claims

| Claim | Evidence | Status today |
| --- | --- | --- |
| Functional correctness | LMS ACVP + RFC vectors; XMSS oracle corpus | planned |
| No index reuse under FM-SW | Model tests, crash injection, Kani (Section 8) | planned |
| No index reuse under adversarial storage | Hardware counter in a separate domain | requires hardware |
| Constant-time chain/hash kernels | ctgrind + gated Callgrind + disassembly | planned |
| Masked implementation | Gadget proof + leakage evaluation | none, not claimed |
| Fault-injection resistance | Hardware countermeasures + evaluation | none, not claimed |
| Power/EM leakage assessment | TVLA on hardware | none, requires hardware |
| Side-channel resistance in general | - | **not claimed** |

Declared non-claims: this plan does not claim constant-time execution,
side-channel resistance, leakage freedom, fault resistance, or masking. It
claims only that specific evidence will be produced or the absence of that
evidence will be recorded.

## 10. Pinned references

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
