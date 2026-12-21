# PQCore interoperability harness

Host-only, byte-for-byte interoperability tests between PQCore and independent
implementations. This directory is a standalone Cargo workspace; it is not a
member of the root workspace and nothing here is linked into a PQCore library
crate. It is not wired into the default CI gate: it depends on optional peer
checkouts and is much slower than the unit-test suite. Run it manually, or from
a dedicated job that provisions the peers.

**Interoperability is not validation.** Passing cases here are functional and
byte-contract evidence only. They are not ACVP/CAVP evidence, not a CMVP or
FIPS 140-3 claim, and do not change any registry row: every registry row stays
`draft` until external validation evidence exists. See the FIPS boundary
section below.

## What is compared

Every case uses the same parameter set on both sides and compares raw bytes:

**KEM (ML-KEM-512/768/1024)**

| Direction | Check |
| --- | --- |
| keygen | `d || z` seed produces byte-identical public key and decapsulation key |
| encaps | deterministic message produces byte-identical ciphertext and shared secret |
| ours -> theirs | PQCore keygen/encaps, peer decapsulation: shared secret equality |
| theirs -> ours | peer keygen/encaps, PQCore decapsulation: shared secret equality |
| cross-import | each side decapsulates with the other side's secret-key encoding (explicit RustCrypto case; Dart imports PQCore's key in the rejection case) |
| implicit rejection | a tampered ciphertext yields the same rejected secret on both sides, different from the valid secret |
| malformed | a non-canonical encapsulation key is rejected by both sides |

**Signature (ML-DSA-44/65/87, SLH-DSA SHA2/SHAKE 128/192/256 s/f)**

| Direction | Check |
| --- | --- |
| keygen | the same seed produces byte-identical public key and secret key |
| ours -> theirs | PQCore keygen/sign, peer verify (with a FIPS 204/205 context string) |
| theirs -> ours | peer keygen/sign, PQCore verify |
| signature bytes | deterministic signing produces byte-identical signatures |
| negative | tampered signatures are rejected by both sides; wrong-context rejection is also checked for ML-DSA and for RustCrypto SLH-DSA |

SLH-DSA `s` parameter sets are extremely slow to sign in every implementation.
They are skipped by default and run with `--slow` (or `PQCORE_INTEROP_SLOW=1`).

## Peers and availability

The harness probes each peer and records presence or absence with an exact
reason. It never fabricates a result for a missing library.

| Peer | Detection | Status on this host |
| --- | --- | --- |
| RustCrypto `ml-kem` 0.3.8, `ml-dsa` 0.1.3, `slh-dsa` 0.2.0 | pinned Cargo dependencies | always built |
| Dart `pqcrypto` 0.5.0 | `dart --version` plus `PQCORE_DART_PQCRYPTO_DIR` (or `PQCORE_DART_WORKSPACE_ROOT` containing `pqcrypto/`) | available: Dart 3.14.0, `pqcrypto` 0.5.0 |
| OpenSSL | `openssl version`, `openssl list -kem-algorithms`, `openssl list -signature-algorithms` (`PQCORE_OPENSSL` overrides the binary) | unavailable: OpenSSL 3.0.13 exposes no ML-KEM/ML-DSA/SLH-DSA providers |
| BoringSSL | `pkg-config boringssl` | unavailable: package not installed |
| AWS-LC | `pkg-config aws-lc` | unavailable: package not installed |
| wolfSSL/wolfCrypt | `pkg-config wolfssl` | unavailable: package not installed |
| liboqs | `pkg-config liboqs` | unavailable: package not installed |

Native providers (OpenSSL, BoringSSL, AWS-LC, wolfSSL, liboqs) need a
PQ-capable installation before a byte-level adapter can exist. The harness
records their detection state today so results are never implied.

## Dart peer

The Dart adapter reuses the design of the Dart repository's own interop tooling
(`tool/interop_common`, `tool/openssl_interop`, `tool/liboqs_interop`):

- **Reused:** the provider-neutral parameter inventory (3 ML-KEM sets, 3
  ML-DSA sets, 12 SLH-DSA sets), standardized sizes, deterministic seeds
  (`d || z` for ML-KEM keygen, 32-byte `m` for encapsulation, `xi` for ML-DSA,
  `SK.seed || SK.prf || PK.seed` for SLH-DSA), the ML-KEM A-G matrix idea
  (sizes, self-consistency, both decapsulation directions, seed-derived key
  equality, public-key round-trip, implicit rejection), and the rule that only
  public keys, ciphertexts, signatures, and deterministic test seeds cross the
  provider boundary in normal interop.
- **Diverged:** instead of Dart FFI into native libraries, the PQCore harness
  drives the Dart package through a line protocol
  (`dart/pqcore_interop.dart`) over stdin/stdout. The Dart checkout is read-only
  input: the harness generates a project under `target/dart-interop` with a
  `pubspec.yaml` path dependency and copies the adapter there. This keeps the
  Dart repository untouched, makes every exchange inspectable as hex, and lets
  the Rust harness compare bytes directly rather than comparing only boolean
  acceptance. Expanded secret keys cross the pipe only inside this local
  test harness so each side can decapsulate/verify with the other's key
  encoding; they are never logged to the matrix.

## Running

The Dart peer is discovered only through the environment, never through a
hardcoded home directory:

```bash
# Point at the pqcrypto checkout (one of these, if you want Dart coverage).
export PQCORE_DART_PQCRYPTO_DIR=/path/to/pqcrypto
# ...or a workspace root that contains pqcrypto/.
export PQCORE_DART_WORKSPACE_ROOT=/path/to/workspace

# OpenSSL executable override (default: `openssl` from PATH).
# export PQCORE_OPENSSL=/path/to/openssl

# Dart executable override (default: `dart` from PATH).
# export PQCORE_DART=/path/to/dart
```

When the Dart SDK or the checkout is absent, the Dart tests record
`UNAVAILABLE: <reason>` and pass; they never fail CI for a missing local peer
and never report a case as executed when it was not.

```bash
# Everything available, fast parameter sets.
cd verification/interop
cargo run --release

# Also SLH-DSA `s` parameter sets (very slow).
cargo run --release -- --slow

# One peer at a time.
cargo run --release -- --rustcrypto-only
cargo run --release -- --dart-only

# Availability only.
cargo run --release -- --detect

# Test targets (RustCrypto always, Dart when available).
cargo test --release --test rustcrypto
cargo test --release --test dart -- --nocapture

# Prove the Dart-absent path stays green.
env -u PQCORE_DART_PQCRYPTO_DIR -u PQCORE_DART_WORKSPACE_ROOT \
  cargo test --release --test dart -- --nocapture

# Formatting and lints for this workspace.
cargo fmt -- --check
cargo clippy --all-targets -- -D warnings
```

`cargo run` writes the Markdown matrix to `target/interop-matrix.md` and exits
non-zero if any executed case fails.

## FIPS boundary

| Algorithm | Standard | Boundary status |
| --- | --- | --- |
| ML-KEM | FIPS 203 | standardized; validation candidate, all registry rows `draft` |
| ML-DSA | FIPS 204 | standardized; validation candidate, all registry rows `draft` |
| SLH-DSA | FIPS 205 | standardized; validation candidate, all registry rows `draft` |
| LMS/HSS, XMSS/XMSS^MT | SP 800-208 (and RFC 8554/8391) | approved stateful hash-based signatures; not covered in this revision (their crates were under concurrent edit and no independent peer was wired) |
| FN-DSA | FIPS 206 (draft, not final) | candidate; no stable interop peer, not covered |
| HQC | FIPS 207 (planned) | candidate; **not an approved algorithm**, outside the approved-mode boundary |
| FrodoKEM | not a FIPS standard | **not approved**, outside the FIPS boundary |

Interop rows for non-approved algorithms would never be counted as
approved-mode evidence. This harness only exercises ML-KEM, ML-DSA, and
SLH-DSA, which are the standardized families with independent peers on this
host.

## Results

Executed 2026-12-21 on x86_64 Linux with Dart 3.14.0 / `pqcrypto` 0.5.0 and
RustCrypto `ml-kem` 0.3.8, `ml-dsa` 0.1.3, `slh-dsa` 0.2.0.

| Implementation | Algorithm | Parameter sets | Directions executed | Result |
| --- | --- | --- | --- | --- |
| RustCrypto `ml-kem` 0.3.8 | ML-KEM | 512, 768, 1024 | keygen pk/sk bytes, encaps ct/ss bytes, ours -> theirs, theirs -> ours, sk cross-import, implicit rejection, malformed pk | 27 PASS |
| RustCrypto `ml-dsa` 0.1.3 | ML-DSA | 44, 65, 87 | keygen pk/sk bytes, signature bytes, ours -> theirs, theirs -> ours, wrong context, tampered signature | 21 PASS |
| RustCrypto `slh-dsa` 0.2.0 | SLH-DSA | 6 `f` sets | keygen pk/sk bytes, signature bytes, ours -> theirs, theirs -> ours, wrong context, tampered signature | 42 PASS |
| RustCrypto `slh-dsa` 0.2.0 | SLH-DSA | 6 `s` sets | all directions | 42 PASS with `PQCORE_INTEROP_SLOW=1` (skipped by default) |
| Dart `pqcrypto` 0.5.0 | ML-KEM | 512, 768, 1024 | keygen pk/sk bytes, encaps ct/ss bytes, ours -> theirs, theirs -> ours, implicit rejection, malformed pk | 24 PASS |
| Dart `pqcrypto` 0.5.0 | ML-DSA | 44, 65, 87 | keygen pk/sk bytes, signature bytes, ours -> theirs, theirs -> ours, wrong context, tampered signature | 21 PASS |
| Dart `pqcrypto` 0.5.0 | SLH-DSA | 6 `f` sets | keygen pk/sk bytes, signature bytes, ours -> theirs, theirs -> ours, tampered signature | 36 PASS |
| Dart `pqcrypto` 0.5.0 | SLH-DSA | 6 `s` sets | keygen pk/sk bytes, signature bytes, ours -> theirs, theirs -> ours, tampered signature | 36 PASS with `PQCORE_INTEROP_SLOW=1` (skipped by default) |
| OpenSSL 3.0.13 | all | all | all | UNAVAILABLE: installed OpenSSL exposes no ML-KEM/ML-DSA/SLH-DSA providers; PQ interop requires OpenSSL 3.5+ |
| BoringSSL | all | all | all | UNAVAILABLE: `pkg-config boringssl` not installed |
| AWS-LC | all | all | all | UNAVAILABLE: `pkg-config aws-lc` not installed |
| wolfSSL/wolfCrypt | all | all | all | UNAVAILABLE: `pkg-config wolfssl` not installed |
| liboqs | all | all | all | UNAVAILABLE: `pkg-config liboqs` not installed |

Every executed case passed; there are no failing rows. The unavailable rows are
recorded, not skipped, and no result is claimed for them.

Exact commands that produced the table:

```bash
cd verification/interop
cargo test --test rustcrypto mlkem_bidirectional
cargo test --test rustcrypto mldsa_bidirectional
cargo test --test rustcrypto slhdsa_bidirectional_fast_sets
PQCORE_INTEROP_SLOW=1 cargo test --release --test rustcrypto slhdsa_bidirectional_fast_sets
PQCORE_DART_PQCRYPTO_DIR="$PQCORE_DART_PQCRYPTO_DIR" \
  cargo test --test dart dart_mlkem_bidirectional -- --nocapture
PQCORE_DART_PQCRYPTO_DIR="$PQCORE_DART_PQCRYPTO_DIR" \
  cargo test --test dart dart_mldsa_bidirectional -- --nocapture
PQCORE_DART_PQCRYPTO_DIR="$PQCORE_DART_PQCRYPTO_DIR" \
  cargo test --test dart dart_slhdsa_bidirectional -- --nocapture
PQCORE_INTEROP_SLOW=1 PQCORE_DART_PQCRYPTO_DIR="$PQCORE_DART_PQCRYPTO_DIR" \
  cargo test --release --test dart dart_slhdsa_bidirectional -- --nocapture
env -u PQCORE_DART_PQCRYPTO_DIR -u PQCORE_DART_WORKSPACE_ROOT \
  cargo test --test dart   # Dart-absent path: records UNAVAILABLE, passes
cargo run -- --detect
```

