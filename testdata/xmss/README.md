# XMSS/XMSS^MT corpora

## Third-party oracle corpus (`oracle.txt`)

No official NIST XMSS ACVP/CAVP vector set exists at the locations checked in
`docs/planning/LMS_XMSS.md` Section 10. This corpus is therefore an explicitly
**third-party oracle**, not NIST data and not validation evidence.

Generator: `XMSS/xmss-reference` (CC0 1.0), commit
`171ccbd26f098542a67eb5d2b128281c80bd71a6`, README SHA-256
`a26e60f29d3765af5707a498254b4e185d3fa23e5c60bc7c777f9b4ea3a9753d`
(the pin recorded in the plan). A small harness links the reference's
`xmss_core.c` (non-fast core) and, for each parameter set:

1. derives a key pair from the deterministic seed `00 01 02 ... (3n-1)`
   (`S_XMSS || SK_PRF || SEED`),
2. sets the leaf index to 3,
3. signs `PQCore oracle <xmss|xmssmt> <oid>`,
4. prints the public key (`root || SEED`), the signature, and the message.

Each line is `kind oid index public_key signature message`, all hexadecimal.

Coverage limits, stated exactly:

- The reference supports only the RFC 8391 hash functions. It has no
  SHA-256/192 sets and its SHAKE sets are the RFC SHAKE128/SHAKE256 sets, not
  SP 800-208's domain-separated SHAKE256 sets. The oracle therefore covers the
  SHA-256 family only: `XMSS-SHA2_10_256`, `XMSS-SHA2_16_256`, and the
  XMSSMT-SHA2 sets `20/2`, `20/4`, `40/4`, `40/8`, `60/6`, `60/12`.
- `XMSS-SHA2_20_256`, `XMSSMT-SHA2_40/2_256`, and `XMSSMT-SHA2_60/3_256` are
  absent because their per-layer height is 20: one tree costs 2^20 WOTS+
  keys, about 4.5 hours in the reference C build on this host (measured:
  16 seconds for a 2^10 tree). Generating them is possible, not impossible,
  but does not fit a bounded test run.
- The other 33 approved sets have no oracle because no independently pinned
  implementation of the SP 800-208 extensions was available offline. They
  are covered by round-trip, metadata, strict-codec, and negative tests.

The Rust test `tests/oracle.rs` checks every record by verifying the signature
against the public key and then re-signing at the same index with the same
seed; the signature must match byte for byte.
