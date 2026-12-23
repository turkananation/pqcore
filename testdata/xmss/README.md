# XMSS/XMSS^MT corpora

## Third-party oracle corpus (`oracle.txt`)

No official NIST XMSS ACVP/CAVP vector set exists at the locations checked in
`docs/planning/LMS_XMSS.md` Section 10. This corpus is therefore an explicitly
**third-party oracle**, not NIST data and not validation evidence.

Generator: `XMSS/xmss-reference` (CC0 1.0), commit
`171ccbd26f098542a67eb5d2b128281c80bd71a6`, README SHA-256
`a26e60f29d3765af5707a498254b4e185d3fa23e5c60bc7c777f9b4ea3a9753d`
(the pin recorded in the plan), archive SHA-256
`a6c8db104d1bfb500d468faaca4d0426769bace4514da77ee411e2e8992e162d`.
The harness in `generator/` links the reference's non-fast core and, for each
parameter set:

1. derives a key pair from the deterministic seed `00 01 02 ... (3n-1)`
   (`S_XMSS || SK_PRF || SEED`),
2. sets the leaf index to 3,
3. signs `PQCore oracle <xmss|xmssmt> <oid>` (OID in decimal),
4. prints the public key (`root || SEED`), the signature, and the message.

Each line is `kind oid index public_key signature message`, all hexadecimal
except `kind`, `oid` and `index`.

### Coverage

32 of the 44 approved sets, namely every set whose per-layer tree height
`h' = h/d` is at most 16:

- all XMSS sets with h = 10 or h = 16 (8),
- all XMSS^MT sets with h' = 5 or h' = 10 (24).

The original corpus covered the eight SHA-256 sets; the other 24 records were
generated on 2026-12-23 with the harness in `generator/`. The pinned reference
does implement the full SP 800-208 parameter list (its master already contains
the merged PR #10); an earlier version of this README said it did not.

### Coverage limits, stated exactly

- The twelve sets with `h' = 20` are absent: `XMSS-*_20_*` (four hash
  families), and `XMSSMT-*_40/2_*` and `XMSSMT-*_60/3_*` (four families each).
  Cost grows as `2^h'`: measured on this host, one `2^10` tree took about 6
  seconds and one `2^16` tree about 500-570 seconds, so a `2^20` tree is
  roughly two hours. The cheapest absent set (XMSS h = 20) needs at least two
  such trees for one signature, and the 40/2 and 60/3 sets more. Generating
  them is possible, not impossible, but does not fit a bounded test run.
  They are covered by round-trip, metadata, strict-codec, and negative tests,
  not by this oracle.
- Bouncy Castle was evaluated as an additional independent oracle and
  rejected. BC 1.87 (`bcprov-jdk18on-1.87.jar`, SHA-256
  `12d2d3dd82a9ec15e92ec7c7943ee64f6097c6dc12c07e984f1693b77565b9aa`)
  has the SP 800-208 parameter sets and padding, but it expands WOTS+ private
  keys with RFC 8391's `PRF` instead of the `PRFkeygen` that SP 800-208
  Section 6.2 requires, so its roots and signatures do not verify against
  this implementation. BC 1.77 (`libbcprov-java` 1.77-1) has no 192-bit or
  SP 800-208 SHAKE256 XMSS OIDs at all.

The Rust test `tests/oracle.rs` checks every record by verifying the signature
against the public key and then re-signing it at the same index with the same
seed; records with `h' <= 5` must match byte for byte. The 192-bit records
exposed a length bug in the XMSS `H_msg` index encoding (a 32-byte buffer was
hashed instead of the `n`-byte index); it is fixed, and `tests/oracle.rs` is
the regression test.
