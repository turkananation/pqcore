# HQC known-answer test corpus

Origin: the HQC reference implementation repository, <https://gitlab.com/pqc-hqc/hqc>,
`main` branch at commit `0b97cb0c70eed06fe1763eeb9b9ef301574b9e8f` (2026-12-15),
fetched 2026-12-20. The files are `kats/ref/hqc-{1,3,5}/PQCkemKAT_32.rsp` upstream.

License: public domain. The upstream `LICENSE` file states "This software is
released into the public domain." The KAT files contain only test data.

These values correspond to HQC specification v5.1 (2026-11-09). The v5.1
parameter update changed the weights relative to v5.0, so KATs from another
specification version do not match.

| File | SHA-256 |
| --- | --- |
| `hqc-1/PQCkemKAT_32.rsp` | `c3f6ce304a00685e3aa356ef7cd81dbb35d985a1ff7123610bed9582e3638c1e` |
| `hqc-3/PQCkemKAT_32.rsp` | `7dcb2b670d1e108c0d7dc0c88b466c63c121de5ac4f96fd2e868c7040065a4ff` |
| `hqc-5/PQCkemKAT_32.rsp` | `e5066df4ec3dbe012d60a4a66ce5e0c2f1996d11af8a8eb66333f15b51095edb` |

Field format: the NIST KEM KAT response format. Each record has `count`,
`seed` (48 bytes), `pk`, `sk`, `ct`, and `ss`, all hexadecimal. There are 100
records per file, `count` runs from 0 to 99, and no record is sampled.

How the records are generated (upstream `packaging/utils/helpers/main_kat.c`):
the 48-byte `seed` initializes the NIST AES-256-CTR DRBG; the DRBG then feeds
`crypto_kem_keypair` (32 bytes of `seedKEM` for HQC v5.1), and then
`crypto_kem_enc` (the `k/8`-byte message followed by the 16-byte salt). The
DRBG is reproduced inside the consuming harness, not in the library.

Consuming harness:
`crates/algos/experimental/pqcore-hqc/tests/kat.rs`. It verifies
`keygen_derand`, `encaps_derand`, and `decaps` for every record and fails on a
missing field, an unknown field, a duplicate `count`, truncated hex, or a
record-count mismatch.
