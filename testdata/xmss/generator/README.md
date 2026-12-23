# XMSS/XMSS^MT oracle generator

This directory holds the deterministic harness that produced the records in
`../oracle.txt` for the SP 800-208 sets beyond the original eight.

## Provenance

- Generator: `XMSS/xmss-reference` (CC0 1.0), commit
  `171ccbd26f098542a67eb5d2b128281c80bd71a6` (master), README SHA-256
  `a26e60f29d3765af5707a498254b4e185d3fa23e5c60bc7c777f9b4ea3a9753d`.
  GitHub archive SHA-256:
  `a6c8db104d1bfb500d468faaca4d0426769bace4514da77ee411e2e8992e162d`.
- Toolchain: GCC 13 (`/usr/bin/gcc`), OpenSSL `libcrypto`, x86-64 Linux.
- The reference is not vendored. Fetch the commit and build against it:

  ```sh
  curl -L -o xmss-reference.tar.gz \
    https://github.com/XMSS/xmss-reference/archive/171ccbd26f098542a67eb5d2b128281c80bd71a6.tar.gz
  sha256sum xmss-reference.tar.gz   # a6c8db10...
  tar xzf xmss-reference.tar.gz
  make XMSS_REFERENCE=./xmss-reference-171ccbd26f098542a67eb5d2b128281c80bd71a6
  ```

## What the harness does

`oracle <xmss|xmssmt> <oid-decimal>` configures the parameter set with the
reference's own `xmss_parse_oid` / `xmssmt_parse_oid`, then:

1. derives a key pair with `xmssmt_core_seed_keypair` from the deterministic
   seed `00 01 02 ... (3n-1)` = `S_XMSS || SK_PRF || SEED` (`randombytes` is
   overridden to replay that fixed stream),
2. writes leaf index 3 into the secret key,
3. signs `PQCore oracle <kind> <oid>` (ASCII, OID in decimal),
4. prints `kind oid index public_key signature message`, all hexadecimal
   except `kind`, `oid` and `index` - the same format as `../oracle.txt`.

`public_key` is the reference's `root || SEED` (no OID prefix); `signature`
is the reference's signature without the appended message.

Example:

```sh
./oracle xmss 1
```

reproduces the first line of `../oracle.txt` byte for byte.

## Coverage

The reference at this commit implements every SP 800-208 parameter set
(SHA-256, SHA-256/192, SHAKE256/256, SHAKE256/192 in the XMSS and XMSS^MT
namespaces). The practical limit is time, not support: cost grows with the
per-layer tree height `h' = h/d`.

Measured on this host (4 cores, several trees in parallel, GCC -O3):

| per-layer height | sets                          | seconds per record |
|------------------|-------------------------------|--------------------|
| 5                | XMSSMT 20/4, 40/8, 60/12      | 1-6                |
| 10               | XMSS h=10, XMSSMT 20/2, 40/4, 60/6 | 14-91         |
| 16               | XMSS h=16                    | 892-1140           |
| 20               | not generated                 | ~2 hours per tree  |

A `2^20` tree is sixteen times a `2^16` tree, and one signature needs at least
two trees (key generation plus the auth path), so the h'=20 sets do not fit a
bounded run.

This is a third-party oracle, not NIST ACVP/CAVP data and not validation
evidence.
