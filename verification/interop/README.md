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

| Peer | Detection | Status on this host (2026-12-22) |
| --- | --- | --- |
| RustCrypto `ml-kem` 0.3.8, `ml-dsa` 0.1.3, `slh-dsa` 0.2.0 | pinned Cargo dependencies | always built |
| Dart `pqcrypto` 0.5.0 | `dart --version` plus `PQCORE_DART_PQCRYPTO_DIR` (or `PQCORE_DART_WORKSPACE_ROOT` containing `pqcrypto/`) | available: Dart 3.14.0, `pqcrypto` 0.5.0 at the checkout supplied through `PQCORE_DART_PQCRYPTO_DIR` |
| OpenSSL | `openssl version`, `openssl list -kem-algorithms`, `openssl list -signature-algorithms`; every candidate from `PQCORE_OPENSSL`, `PATH`, `/usr/local`, `/opt/homebrew`, `/usr/bin`, `/bin` is probed and the newest is selected (`PQCORE_OPENSSL` overrides the binary) | pinned 4.1.1 (`openssl-4.1.1`, commit `e6d19b7e`) built at `/tmp/pqinterop/openssl`; the distro 3.0.13 is also probed. Default provider exposes ML-KEM-512/768/1024, ML-DSA-44/65/87 and all 12 SLH-DSA sets. Byte-level adapter: 81 PASS |
| BoringSSL | `pkg-config boringssl`; headers and `nm` symbols are probed per algorithm | pinned commit `44fd7610` built at `/tmp/pqinterop/boringssl`. ML-KEM (768/1024), ML-DSA (44/65/87) and SLH-DSA (SHA2-128s, SHAKE-256f) APIs are present. No byte-level adapter, so the rows are capability-only UNAVAILABLE |
| AWS-LC | `pkg-config aws-lc`; headers and `nm` symbols are probed per algorithm | pinned v5.19.0 built at `/tmp/pqinterop/aws-lc`. ML-KEM and ML-DSA APIs are present; SLH-DSA symbols match but the headers expose no matching API. No byte-level adapter, so the rows are capability-only UNAVAILABLE |
| wolfSSL/wolfCrypt | `pkg-config wolfssl`; headers and `nm` symbols are probed per algorithm | source-built 5.9.6 at `/tmp/pqinterop/wolfssl` (the distro 5.6.6 is also installed; `PKG_CONFIG_PATH` selects 5.9.6). Standardized ML-KEM, ML-DSA and SLH-DSA symbols and headers are present. No byte-level adapter, so the rows are capability-only UNAVAILABLE |
| liboqs | `pkg-config liboqs`; headers and `nm` symbols are probed per algorithm | not installed on this host |

Capability is probed per peer **and per algorithm**, never inferred from a
package name: a peer can be installed while one algorithm is missing. OpenSSL
has a byte-level adapter (`PQCORE_OPENSSL_DIR`, below), and its native
capability rows are reported separately from the adapter rows. The other
native providers (BoringSSL, AWS-LC, wolfSSL, liboqs) have no byte-level
adapter in this harness revision, so even a successful capability probe is
recorded as UNAVAILABLE with that distinction - never as a pass.

## Installing peers

Packaged peers and the source-build toolchain (Ubuntu):

```bash
sudo apt-get update && sudo apt-get install -y \
  build-essential pkg-config git cmake ninja-build golang-go perl \
  libssl-dev libwolfssl-dev
```

Dart SDK from the official apt repository (only when the Dart peer is enabled):

```bash
wget -qO- https://dl-ssl.google.com/linux/linux_signing_key.pub | sudo gpg --dearmor -o /usr/share/keyrings/dart.gpg
echo 'deb [signed-by=/usr/share/keyrings/dart.gpg] https://storage.googleapis.com/download.dartlang.org/linux/debian stable main' | sudo tee /etc/apt/sources.list.d/dart_stable.list
sudo apt-get update && sudo apt-get install -y dart
```

The distro OpenSSL is too old for PQ interop, and AWS-LC and BoringSSL are not
packaged at all. Build the pinned sources into a local prefix; nothing is
installed system-wide and no path depends on a home directory. This run used
`/tmp/pqinterop`:

```bash
# Go is required by the AWS-LC and BoringSSL builds.
packaging/interop/install.sh all --prefix /tmp/pqinterop
export PKG_CONFIG_PATH="/tmp/pqinterop/aws-lc/lib/pkgconfig:/tmp/pqinterop/boringssl/lib/pkgconfig"
```

The same script builds the pinned OpenSSL 4.1.1 (tag `openssl-4.1.1`, commit
`e6d19b7ea82019f3b12f1dc6c291e4d7bda36e39`). Point both the CLI probe and the
byte-level adapter at it:

```bash
export PQCORE_OPENSSL="/tmp/pqinterop/openssl/bin/openssl"
export PQCORE_OPENSSL_DIR="/tmp/pqinterop/openssl"   # byte-level adapter
```

wolfSSL is not covered by `install.sh`. The 5.9.6 source build used CMake
(the git checkout has no generated `configure` and the host has no autotools):

```bash
cmake -S /tmp/pqinterop/src/wolfssl -B /tmp/pqinterop/build/wolfssl -G Ninja \
  -DCMAKE_BUILD_TYPE=Release -DCMAKE_INSTALL_PREFIX=/tmp/pqinterop/wolfssl \
  -DBUILD_SHARED_LIBS=OFF -DWOLFSSL_MLKEM=yes -DWOLFSSL_MLDSA=yes -DWOLFSSL_SLHDSA=yes
cmake --build /tmp/pqinterop/build/wolfssl --parallel
cmake --install /tmp/pqinterop/build/wolfssl
export PKG_CONFIG_PATH="$PKG_CONFIG_PATH:/tmp/pqinterop/wolfssl/lib/pkgconfig"
```

`packaging/interop/install.sh --system-deps` prints the apt commands and
`--dry-run` shows every build command without executing it. Installing
OpenSSL 3.0.13 (the Ubuntu package) still leaves it without PQ providers.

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

### Dart repository interop coverage

Studied read-only at the configured checkout. The Dart project ships two
unpublished provider harnesses plus a shared inventory
(`tool/interop_common`):

| Harness | Peer | Algorithms | Parameter sets |
| --- | --- | --- | --- |
| `tool/openssl_interop` | OpenSSL >= 3.5 (the build script pins and digest-verifies OpenSSL 4.0.1) | ML-KEM, ML-DSA, SLH-DSA | 3 ML-KEM, 3 ML-DSA, all 12 SLH-DSA |
| `tool/liboqs_interop` | liboqs 0.15.0 (pinned commit; only the 18 algorithms under test are built) | ML-KEM, ML-DSA, SLH-DSA | 3 ML-KEM, 3 ML-DSA, all 12 pure SLH-DSA |

Directions and checks in the Dart harnesses:

- **ML-KEM (OpenSSL):** FIPS 203 sizes, self-consistency on each side,
  bidirectional cross-decapsulation fuzzed over 24 keypairs per side,
  `(d || z)` seeded key equivalence, seed-derived keypair exchange in both
  directions, public-key wire round-trip, implicit-rejection `J(z || c)`
  agreement, and a truncated-public-key negative.
- **ML-DSA (OpenSSL):** seeded keypair byte equality, hedged signature byte
  equality (context string plus supplied randomness), and cross-verification in
  both directions.
- **SLH-DSA (OpenSSL):** all 12 sets, seeded keys, and byte-exact internal and
  external signatures.
- **liboqs:** ML-KEM encapsulation/decapsulation in both directions, ML-DSA
  pure signatures with context strings in both directions, and all 12 pure
  SLH-DSA sets with context strings in both directions.

Direction mapping between the Dart test levels and our matrix rows:

| Dart level | PQCore direction |
| --- | --- |
| sizes | `keygen pk bytes`, `keygen sk bytes`, `encaps ct bytes`, `encaps ss bytes` |
| A / B (self-consistency) | deterministic byte equality of each side's own outputs |
| C | `our encaps -> their decaps` |
| D | `their encaps -> our decaps` |
| E | `keygen pk bytes` / `keygen sk bytes` (both are seed-derived) |
| E-exchange | the two cross directions above |
| F (public-key round-trip) | `keygen pk bytes` (raw encoding equality) |
| G | `implicit rejection agreement` |
| truncated-pk negative | `malformed pk rejection` (we use a non-canonical key) |
| ML-DSA / SLH-DSA cross checks | `our sign -> their verify`, `their sign -> our verify`, `signature bytes` |

**Reused in this harness:** raw (non-DER) encodings, deterministic seed
material, both cross directions, implicit-rejection agreement, malformed or
truncated public-key negatives, wrong-context and tampered-signature negatives,
the 12-set SLH-DSA inventory, and skip-with-reason when a provider is missing.

**Divergences:** the peer here is the pure-Dart `pqcrypto` package driven over
a line protocol, not OpenSSL/liboqs through FFI; cross-direction cases run once
deterministically rather than 24 fuzz iterations (gate runtime); the malformed
public-key negative uses a non-canonical key rather than a truncated one; and
the Dart rows omit `sk encoding cross-import` because the protocol only imports
the peer secret key for decapsulation. Dart supports exactly ML-KEM, ML-DSA,
and SLH-DSA, so those are all the algorithms both sides support.

Running the Dart repository entry points from a throwaway copy under `/tmp`
(the checkout itself is untouched):

```bash
# tool/openssl_interop
dart test --concurrency=1   # +0 ~3: All tests skipped.
# tool/liboqs_interop
dart test --concurrency=1   # +0 ~4: All tests skipped.
```

Both skip because neither native provider is built on this host: the OpenSSL
probe paths (`/usr/local/lib{,64}/libcrypto.so`) do not exist and liboqs is not
installed. The Dart SDK itself is available.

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
# OpenSSL prefix for the byte-level adapter. build.rs links libcrypto from
# <prefix>/lib64 or <prefix>/lib; without it only the CLI probe runs.
# export PQCORE_OPENSSL_DIR=/path/to/openssl

# pkg-config discovery for BoringSSL, AWS-LC and wolfSSL.
# export PKG_CONFIG_PATH="/path/to/aws-lc/lib/pkgconfig:/path/to/boringssl/lib/pkgconfig:/path/to/wolfssl/lib/pkgconfig"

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

# One peer at a time (--no-native omits the discovery rows).
cargo run --release -- --rustcrypto-only --no-native
cargo run --release -- --dart-only --no-native
cargo run --release -- --openssl-only   # needs PQCORE_OPENSSL_DIR at build time
cargo run --release -- --native-only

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

`cargo run` writes the Markdown matrix to `target/interop-matrix.md`, the
machine-readable matrix to `target/interop-matrix.json`, and exits non-zero if
any executed case fails. The `interop.yml` workflow runs one job per peer,
uploads each fragment, and aggregates them into one artifact.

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

Executed 2026-12-22 on x86_64 Linux (Ubuntu 24.04) with the full peer set
(`cargo run --release --locked`):

- **OpenSSL 4.1.1** - tag `openssl-4.1.1`, commit
  `e6d19b7ea82019f3b12f1dc6c291e4d7bda36e39`, built at
  `/tmp/pqinterop/openssl`; byte-level adapter linked through
  `PQCORE_OPENSSL_DIR`.
- **BoringSSL** - commit `44fd7610cb31e1be32736ed9028073f446cc6976` at
  `/tmp/pqinterop/boringssl`; capability probe only.
- **AWS-LC** - v5.19.0 at `/tmp/pqinterop/aws-lc`; capability probe only.
- **wolfSSL/wolfCrypt** - 5.9.6 at `/tmp/pqinterop/wolfssl` (the distro 5.6.6
  is also installed); capability probe only.
- **Dart** 3.14.0 / `pqcrypto` 0.5.0, checkout supplied through
  `PQCORE_DART_PQCRYPTO_DIR`.
- **RustCrypto** `ml-kem` 0.3.8, `ml-dsa` 0.1.3, `slh-dsa` 0.2.0.

285 rows: **252 PASS, 0 FAIL, 15 UNAVAILABLE, 18 SKIP**. Every executed case
passed. The 18 SKIPs are the SLH-DSA `s` parameter sets for the three
byte-level peers (RustCrypto, OpenSSL, Dart); they run with `--slow`. The 15
UNAVAILABLE rows are the native capability rows: OpenSSL's are duplicated by
its byte-level adapter rows; BoringSSL, AWS-LC and wolfSSL expose PQC APIs but
have no byte-level adapter in this revision; liboqs is not installed.
UNAVAILABLE rows carry their exact version and probe reason and are never
counted as a pass. Interop is functional evidence only, not validation; see
the FIPS boundary above.

| Peer | Version / pin | Path | Probe / adapter | Result |
| --- | --- | --- | --- | --- |
| OpenSSL | 4.1.1 (`openssl-4.1.1`) | `/tmp/pqinterop/openssl` | byte-level adapter | 81 PASS, 6 SKIP |
| Dart `pqcrypto` | 0.5.0 / Dart 3.14.0 | `PQCORE_DART_PQCRYPTO_DIR` | line protocol | 81 PASS, 6 SKIP |
| RustCrypto `ml-kem` | 0.3.8 | Cargo | byte-level | 27 PASS |
| RustCrypto `ml-dsa` | 0.1.3 | Cargo | byte-level | 21 PASS |
| RustCrypto `slh-dsa` | 0.2.0 | Cargo | byte-level | 42 PASS (6 `f` sets), 6 SKIP (6 `s` sets) |
| BoringSSL | commit `44fd7610` | `/tmp/pqinterop/boringssl` | capability probe | 3 UNAVAILABLE (no adapter) |
| AWS-LC | 5.19.0 | `/tmp/pqinterop/aws-lc` | capability probe | 3 UNAVAILABLE (no adapter) |
| wolfSSL/wolfCrypt | 5.9.6 | `/tmp/pqinterop/wolfssl` | capability probe | 3 UNAVAILABLE (no adapter) |
| liboqs | not installed | - | capability probe | 3 UNAVAILABLE |

Per-algorithm coverage for the byte-level peers: ML-KEM-512/768/1024,
ML-DSA-44/65/87, and the SLH-DSA SHA2/SHAKE 128/192/256 `f` sets, in both
directions plus byte equality, implicit rejection, malformed public keys,
wrong-context and tampered-signature negatives. The SLH-DSA `s` sets are the
only parameter sets not executed.

### Full matrix

Every implementation x algorithm x parameter set x direction row, including
SKIP and UNAVAILABLE:

| Implementation | Algorithm | Parameter set | Direction | Result | Detail |
| --- | --- | --- | --- | --- | --- |
| RustCrypto ml-kem 0.3.8 | ML-KEM | ML-KEM-512 | keygen pk bytes | PASS |  |
| RustCrypto ml-kem 0.3.8 | ML-KEM | ML-KEM-512 | keygen sk bytes | PASS |  |
| RustCrypto ml-kem 0.3.8 | ML-KEM | ML-KEM-512 | encaps ct bytes | PASS |  |
| RustCrypto ml-kem 0.3.8 | ML-KEM | ML-KEM-512 | encaps ss bytes | PASS |  |
| RustCrypto ml-kem 0.3.8 | ML-KEM | ML-KEM-512 | our encaps -> their decaps | PASS |  |
| RustCrypto ml-kem 0.3.8 | ML-KEM | ML-KEM-512 | their encaps -> our decaps | PASS |  |
| RustCrypto ml-kem 0.3.8 | ML-KEM | ML-KEM-512 | sk encoding cross-import | PASS |  |
| RustCrypto ml-kem 0.3.8 | ML-KEM | ML-KEM-512 | implicit rejection agreement | PASS |  |
| RustCrypto ml-kem 0.3.8 | ML-KEM | ML-KEM-512 | malformed pk rejection | PASS |  |
| RustCrypto ml-kem 0.3.8 | ML-KEM | ML-KEM-768 | keygen pk bytes | PASS |  |
| RustCrypto ml-kem 0.3.8 | ML-KEM | ML-KEM-768 | keygen sk bytes | PASS |  |
| RustCrypto ml-kem 0.3.8 | ML-KEM | ML-KEM-768 | encaps ct bytes | PASS |  |
| RustCrypto ml-kem 0.3.8 | ML-KEM | ML-KEM-768 | encaps ss bytes | PASS |  |
| RustCrypto ml-kem 0.3.8 | ML-KEM | ML-KEM-768 | our encaps -> their decaps | PASS |  |
| RustCrypto ml-kem 0.3.8 | ML-KEM | ML-KEM-768 | their encaps -> our decaps | PASS |  |
| RustCrypto ml-kem 0.3.8 | ML-KEM | ML-KEM-768 | sk encoding cross-import | PASS |  |
| RustCrypto ml-kem 0.3.8 | ML-KEM | ML-KEM-768 | implicit rejection agreement | PASS |  |
| RustCrypto ml-kem 0.3.8 | ML-KEM | ML-KEM-768 | malformed pk rejection | PASS |  |
| RustCrypto ml-kem 0.3.8 | ML-KEM | ML-KEM-1024 | keygen pk bytes | PASS |  |
| RustCrypto ml-kem 0.3.8 | ML-KEM | ML-KEM-1024 | keygen sk bytes | PASS |  |
| RustCrypto ml-kem 0.3.8 | ML-KEM | ML-KEM-1024 | encaps ct bytes | PASS |  |
| RustCrypto ml-kem 0.3.8 | ML-KEM | ML-KEM-1024 | encaps ss bytes | PASS |  |
| RustCrypto ml-kem 0.3.8 | ML-KEM | ML-KEM-1024 | our encaps -> their decaps | PASS |  |
| RustCrypto ml-kem 0.3.8 | ML-KEM | ML-KEM-1024 | their encaps -> our decaps | PASS |  |
| RustCrypto ml-kem 0.3.8 | ML-KEM | ML-KEM-1024 | sk encoding cross-import | PASS |  |
| RustCrypto ml-kem 0.3.8 | ML-KEM | ML-KEM-1024 | implicit rejection agreement | PASS |  |
| RustCrypto ml-kem 0.3.8 | ML-KEM | ML-KEM-1024 | malformed pk rejection | PASS |  |
| RustCrypto ml-dsa 0.1.3 | ML-DSA | ML-DSA-44 | keygen pk bytes | PASS |  |
| RustCrypto ml-dsa 0.1.3 | ML-DSA | ML-DSA-44 | keygen sk bytes | PASS |  |
| RustCrypto ml-dsa 0.1.3 | ML-DSA | ML-DSA-44 | signature bytes | PASS |  |
| RustCrypto ml-dsa 0.1.3 | ML-DSA | ML-DSA-44 | our sign -> their verify | PASS |  |
| RustCrypto ml-dsa 0.1.3 | ML-DSA | ML-DSA-44 | their sign -> our verify | PASS |  |
| RustCrypto ml-dsa 0.1.3 | ML-DSA | ML-DSA-44 | wrong context rejected | PASS |  |
| RustCrypto ml-dsa 0.1.3 | ML-DSA | ML-DSA-44 | tampered signature rejected | PASS |  |
| RustCrypto ml-dsa 0.1.3 | ML-DSA | ML-DSA-65 | keygen pk bytes | PASS |  |
| RustCrypto ml-dsa 0.1.3 | ML-DSA | ML-DSA-65 | keygen sk bytes | PASS |  |
| RustCrypto ml-dsa 0.1.3 | ML-DSA | ML-DSA-65 | signature bytes | PASS |  |
| RustCrypto ml-dsa 0.1.3 | ML-DSA | ML-DSA-65 | our sign -> their verify | PASS |  |
| RustCrypto ml-dsa 0.1.3 | ML-DSA | ML-DSA-65 | their sign -> our verify | PASS |  |
| RustCrypto ml-dsa 0.1.3 | ML-DSA | ML-DSA-65 | wrong context rejected | PASS |  |
| RustCrypto ml-dsa 0.1.3 | ML-DSA | ML-DSA-65 | tampered signature rejected | PASS |  |
| RustCrypto ml-dsa 0.1.3 | ML-DSA | ML-DSA-87 | keygen pk bytes | PASS |  |
| RustCrypto ml-dsa 0.1.3 | ML-DSA | ML-DSA-87 | keygen sk bytes | PASS |  |
| RustCrypto ml-dsa 0.1.3 | ML-DSA | ML-DSA-87 | signature bytes | PASS |  |
| RustCrypto ml-dsa 0.1.3 | ML-DSA | ML-DSA-87 | our sign -> their verify | PASS |  |
| RustCrypto ml-dsa 0.1.3 | ML-DSA | ML-DSA-87 | their sign -> our verify | PASS |  |
| RustCrypto ml-dsa 0.1.3 | ML-DSA | ML-DSA-87 | wrong context rejected | PASS |  |
| RustCrypto ml-dsa 0.1.3 | ML-DSA | ML-DSA-87 | tampered signature rejected | PASS |  |
| RustCrypto slh-dsa 0.2.0 | SLH-DSA | SLH-DSA-SHA2-128f | keygen pk bytes | PASS |  |
| RustCrypto slh-dsa 0.2.0 | SLH-DSA | SLH-DSA-SHA2-128f | keygen sk bytes | PASS |  |
| RustCrypto slh-dsa 0.2.0 | SLH-DSA | SLH-DSA-SHA2-128f | signature bytes | PASS |  |
| RustCrypto slh-dsa 0.2.0 | SLH-DSA | SLH-DSA-SHA2-128f | our sign -> their verify | PASS |  |
| RustCrypto slh-dsa 0.2.0 | SLH-DSA | SLH-DSA-SHA2-128f | their sign -> our verify | PASS |  |
| RustCrypto slh-dsa 0.2.0 | SLH-DSA | SLH-DSA-SHA2-128f | wrong context rejected | PASS |  |
| RustCrypto slh-dsa 0.2.0 | SLH-DSA | SLH-DSA-SHA2-128f | tampered signature rejected | PASS |  |
| RustCrypto slh-dsa 0.2.0 | SLH-DSA | SLH-DSA-SHAKE-128f | keygen pk bytes | PASS |  |
| RustCrypto slh-dsa 0.2.0 | SLH-DSA | SLH-DSA-SHAKE-128f | keygen sk bytes | PASS |  |
| RustCrypto slh-dsa 0.2.0 | SLH-DSA | SLH-DSA-SHAKE-128f | signature bytes | PASS |  |
| RustCrypto slh-dsa 0.2.0 | SLH-DSA | SLH-DSA-SHAKE-128f | our sign -> their verify | PASS |  |
| RustCrypto slh-dsa 0.2.0 | SLH-DSA | SLH-DSA-SHAKE-128f | their sign -> our verify | PASS |  |
| RustCrypto slh-dsa 0.2.0 | SLH-DSA | SLH-DSA-SHAKE-128f | wrong context rejected | PASS |  |
| RustCrypto slh-dsa 0.2.0 | SLH-DSA | SLH-DSA-SHAKE-128f | tampered signature rejected | PASS |  |
| RustCrypto slh-dsa 0.2.0 | SLH-DSA | SLH-DSA-SHA2-192f | keygen pk bytes | PASS |  |
| RustCrypto slh-dsa 0.2.0 | SLH-DSA | SLH-DSA-SHA2-192f | keygen sk bytes | PASS |  |
| RustCrypto slh-dsa 0.2.0 | SLH-DSA | SLH-DSA-SHA2-192f | signature bytes | PASS |  |
| RustCrypto slh-dsa 0.2.0 | SLH-DSA | SLH-DSA-SHA2-192f | our sign -> their verify | PASS |  |
| RustCrypto slh-dsa 0.2.0 | SLH-DSA | SLH-DSA-SHA2-192f | their sign -> our verify | PASS |  |
| RustCrypto slh-dsa 0.2.0 | SLH-DSA | SLH-DSA-SHA2-192f | wrong context rejected | PASS |  |
| RustCrypto slh-dsa 0.2.0 | SLH-DSA | SLH-DSA-SHA2-192f | tampered signature rejected | PASS |  |
| RustCrypto slh-dsa 0.2.0 | SLH-DSA | SLH-DSA-SHAKE-192f | keygen pk bytes | PASS |  |
| RustCrypto slh-dsa 0.2.0 | SLH-DSA | SLH-DSA-SHAKE-192f | keygen sk bytes | PASS |  |
| RustCrypto slh-dsa 0.2.0 | SLH-DSA | SLH-DSA-SHAKE-192f | signature bytes | PASS |  |
| RustCrypto slh-dsa 0.2.0 | SLH-DSA | SLH-DSA-SHAKE-192f | our sign -> their verify | PASS |  |
| RustCrypto slh-dsa 0.2.0 | SLH-DSA | SLH-DSA-SHAKE-192f | their sign -> our verify | PASS |  |
| RustCrypto slh-dsa 0.2.0 | SLH-DSA | SLH-DSA-SHAKE-192f | wrong context rejected | PASS |  |
| RustCrypto slh-dsa 0.2.0 | SLH-DSA | SLH-DSA-SHAKE-192f | tampered signature rejected | PASS |  |
| RustCrypto slh-dsa 0.2.0 | SLH-DSA | SLH-DSA-SHA2-256f | keygen pk bytes | PASS |  |
| RustCrypto slh-dsa 0.2.0 | SLH-DSA | SLH-DSA-SHA2-256f | keygen sk bytes | PASS |  |
| RustCrypto slh-dsa 0.2.0 | SLH-DSA | SLH-DSA-SHA2-256f | signature bytes | PASS |  |
| RustCrypto slh-dsa 0.2.0 | SLH-DSA | SLH-DSA-SHA2-256f | our sign -> their verify | PASS |  |
| RustCrypto slh-dsa 0.2.0 | SLH-DSA | SLH-DSA-SHA2-256f | their sign -> our verify | PASS |  |
| RustCrypto slh-dsa 0.2.0 | SLH-DSA | SLH-DSA-SHA2-256f | wrong context rejected | PASS |  |
| RustCrypto slh-dsa 0.2.0 | SLH-DSA | SLH-DSA-SHA2-256f | tampered signature rejected | PASS |  |
| RustCrypto slh-dsa 0.2.0 | SLH-DSA | SLH-DSA-SHAKE-256f | keygen pk bytes | PASS |  |
| RustCrypto slh-dsa 0.2.0 | SLH-DSA | SLH-DSA-SHAKE-256f | keygen sk bytes | PASS |  |
| RustCrypto slh-dsa 0.2.0 | SLH-DSA | SLH-DSA-SHAKE-256f | signature bytes | PASS |  |
| RustCrypto slh-dsa 0.2.0 | SLH-DSA | SLH-DSA-SHAKE-256f | our sign -> their verify | PASS |  |
| RustCrypto slh-dsa 0.2.0 | SLH-DSA | SLH-DSA-SHAKE-256f | their sign -> our verify | PASS |  |
| RustCrypto slh-dsa 0.2.0 | SLH-DSA | SLH-DSA-SHAKE-256f | wrong context rejected | PASS |  |
| RustCrypto slh-dsa 0.2.0 | SLH-DSA | SLH-DSA-SHAKE-256f | tampered signature rejected | PASS |  |
| RustCrypto slh-dsa 0.2.0 | SLH-DSA | SLH-DSA-SHA2-128s | all directions | SKIP | slow `s` parameter set; rerun with --slow (or PQCORE_INTEROP_SLOW=1) |
| RustCrypto slh-dsa 0.2.0 | SLH-DSA | SLH-DSA-SHAKE-128s | all directions | SKIP | slow `s` parameter set; rerun with --slow (or PQCORE_INTEROP_SLOW=1) |
| RustCrypto slh-dsa 0.2.0 | SLH-DSA | SLH-DSA-SHA2-192s | all directions | SKIP | slow `s` parameter set; rerun with --slow (or PQCORE_INTEROP_SLOW=1) |
| RustCrypto slh-dsa 0.2.0 | SLH-DSA | SLH-DSA-SHAKE-192s | all directions | SKIP | slow `s` parameter set; rerun with --slow (or PQCORE_INTEROP_SLOW=1) |
| RustCrypto slh-dsa 0.2.0 | SLH-DSA | SLH-DSA-SHA2-256s | all directions | SKIP | slow `s` parameter set; rerun with --slow (or PQCORE_INTEROP_SLOW=1) |
| RustCrypto slh-dsa 0.2.0 | SLH-DSA | SLH-DSA-SHAKE-256s | all directions | SKIP | slow `s` parameter set; rerun with --slow (or PQCORE_INTEROP_SLOW=1) |
| OpenSSL 4.1.1 (byte-level) | ML-KEM | ML-KEM-512 | keygen pk bytes | PASS |  |
| OpenSSL 4.1.1 (byte-level) | ML-KEM | ML-KEM-512 | keygen sk bytes | PASS |  |
| OpenSSL 4.1.1 (byte-level) | ML-KEM | ML-KEM-512 | our keygen -> their encaps -> our decaps | PASS |  |
| OpenSSL 4.1.1 (byte-level) | ML-KEM | ML-KEM-512 | their keygen -> our encaps -> their decaps | PASS |  |
| OpenSSL 4.1.1 (byte-level) | ML-KEM | ML-KEM-512 | implicit rejection agreement | PASS |  |
| OpenSSL 4.1.1 (byte-level) | ML-KEM | ML-KEM-512 | malformed pk rejection | PASS |  |
| OpenSSL 4.1.1 (byte-level) | ML-KEM | ML-KEM-768 | keygen pk bytes | PASS |  |
| OpenSSL 4.1.1 (byte-level) | ML-KEM | ML-KEM-768 | keygen sk bytes | PASS |  |
| OpenSSL 4.1.1 (byte-level) | ML-KEM | ML-KEM-768 | our keygen -> their encaps -> our decaps | PASS |  |
| OpenSSL 4.1.1 (byte-level) | ML-KEM | ML-KEM-768 | their keygen -> our encaps -> their decaps | PASS |  |
| OpenSSL 4.1.1 (byte-level) | ML-KEM | ML-KEM-768 | implicit rejection agreement | PASS |  |
| OpenSSL 4.1.1 (byte-level) | ML-KEM | ML-KEM-768 | malformed pk rejection | PASS |  |
| OpenSSL 4.1.1 (byte-level) | ML-KEM | ML-KEM-1024 | keygen pk bytes | PASS |  |
| OpenSSL 4.1.1 (byte-level) | ML-KEM | ML-KEM-1024 | keygen sk bytes | PASS |  |
| OpenSSL 4.1.1 (byte-level) | ML-KEM | ML-KEM-1024 | our keygen -> their encaps -> our decaps | PASS |  |
| OpenSSL 4.1.1 (byte-level) | ML-KEM | ML-KEM-1024 | their keygen -> our encaps -> their decaps | PASS |  |
| OpenSSL 4.1.1 (byte-level) | ML-KEM | ML-KEM-1024 | implicit rejection agreement | PASS |  |
| OpenSSL 4.1.1 (byte-level) | ML-KEM | ML-KEM-1024 | malformed pk rejection | PASS |  |
| OpenSSL 4.1.1 (byte-level) | ML-DSA | ML-DSA-44 | keygen pk bytes | PASS |  |
| OpenSSL 4.1.1 (byte-level) | ML-DSA | ML-DSA-44 | keygen sk bytes | PASS |  |
| OpenSSL 4.1.1 (byte-level) | ML-DSA | ML-DSA-44 | signature bytes | PASS |  |
| OpenSSL 4.1.1 (byte-level) | ML-DSA | ML-DSA-44 | our sign -> their verify | PASS |  |
| OpenSSL 4.1.1 (byte-level) | ML-DSA | ML-DSA-44 | their sign -> our verify | PASS |  |
| OpenSSL 4.1.1 (byte-level) | ML-DSA | ML-DSA-44 | wrong context rejected | PASS |  |
| OpenSSL 4.1.1 (byte-level) | ML-DSA | ML-DSA-44 | tampered signature rejected | PASS |  |
| OpenSSL 4.1.1 (byte-level) | ML-DSA | ML-DSA-65 | keygen pk bytes | PASS |  |
| OpenSSL 4.1.1 (byte-level) | ML-DSA | ML-DSA-65 | keygen sk bytes | PASS |  |
| OpenSSL 4.1.1 (byte-level) | ML-DSA | ML-DSA-65 | signature bytes | PASS |  |
| OpenSSL 4.1.1 (byte-level) | ML-DSA | ML-DSA-65 | our sign -> their verify | PASS |  |
| OpenSSL 4.1.1 (byte-level) | ML-DSA | ML-DSA-65 | their sign -> our verify | PASS |  |
| OpenSSL 4.1.1 (byte-level) | ML-DSA | ML-DSA-65 | wrong context rejected | PASS |  |
| OpenSSL 4.1.1 (byte-level) | ML-DSA | ML-DSA-65 | tampered signature rejected | PASS |  |
| OpenSSL 4.1.1 (byte-level) | ML-DSA | ML-DSA-87 | keygen pk bytes | PASS |  |
| OpenSSL 4.1.1 (byte-level) | ML-DSA | ML-DSA-87 | keygen sk bytes | PASS |  |
| OpenSSL 4.1.1 (byte-level) | ML-DSA | ML-DSA-87 | signature bytes | PASS |  |
| OpenSSL 4.1.1 (byte-level) | ML-DSA | ML-DSA-87 | our sign -> their verify | PASS |  |
| OpenSSL 4.1.1 (byte-level) | ML-DSA | ML-DSA-87 | their sign -> our verify | PASS |  |
| OpenSSL 4.1.1 (byte-level) | ML-DSA | ML-DSA-87 | wrong context rejected | PASS |  |
| OpenSSL 4.1.1 (byte-level) | ML-DSA | ML-DSA-87 | tampered signature rejected | PASS |  |
| OpenSSL 4.1.1 (byte-level) | SLH-DSA | SLH-DSA-SHA2-128f | keygen pk bytes | PASS |  |
| OpenSSL 4.1.1 (byte-level) | SLH-DSA | SLH-DSA-SHA2-128f | keygen sk bytes | PASS |  |
| OpenSSL 4.1.1 (byte-level) | SLH-DSA | SLH-DSA-SHA2-128f | signature bytes | PASS |  |
| OpenSSL 4.1.1 (byte-level) | SLH-DSA | SLH-DSA-SHA2-128f | our sign -> their verify | PASS |  |
| OpenSSL 4.1.1 (byte-level) | SLH-DSA | SLH-DSA-SHA2-128f | their sign -> our verify | PASS |  |
| OpenSSL 4.1.1 (byte-level) | SLH-DSA | SLH-DSA-SHA2-128f | wrong context rejected | PASS |  |
| OpenSSL 4.1.1 (byte-level) | SLH-DSA | SLH-DSA-SHA2-128f | tampered signature rejected | PASS |  |
| OpenSSL 4.1.1 (byte-level) | SLH-DSA | SLH-DSA-SHAKE-128f | keygen pk bytes | PASS |  |
| OpenSSL 4.1.1 (byte-level) | SLH-DSA | SLH-DSA-SHAKE-128f | keygen sk bytes | PASS |  |
| OpenSSL 4.1.1 (byte-level) | SLH-DSA | SLH-DSA-SHAKE-128f | signature bytes | PASS |  |
| OpenSSL 4.1.1 (byte-level) | SLH-DSA | SLH-DSA-SHAKE-128f | our sign -> their verify | PASS |  |
| OpenSSL 4.1.1 (byte-level) | SLH-DSA | SLH-DSA-SHAKE-128f | their sign -> our verify | PASS |  |
| OpenSSL 4.1.1 (byte-level) | SLH-DSA | SLH-DSA-SHAKE-128f | wrong context rejected | PASS |  |
| OpenSSL 4.1.1 (byte-level) | SLH-DSA | SLH-DSA-SHAKE-128f | tampered signature rejected | PASS |  |
| OpenSSL 4.1.1 (byte-level) | SLH-DSA | SLH-DSA-SHA2-192f | keygen pk bytes | PASS |  |
| OpenSSL 4.1.1 (byte-level) | SLH-DSA | SLH-DSA-SHA2-192f | keygen sk bytes | PASS |  |
| OpenSSL 4.1.1 (byte-level) | SLH-DSA | SLH-DSA-SHA2-192f | signature bytes | PASS |  |
| OpenSSL 4.1.1 (byte-level) | SLH-DSA | SLH-DSA-SHA2-192f | our sign -> their verify | PASS |  |
| OpenSSL 4.1.1 (byte-level) | SLH-DSA | SLH-DSA-SHA2-192f | their sign -> our verify | PASS |  |
| OpenSSL 4.1.1 (byte-level) | SLH-DSA | SLH-DSA-SHA2-192f | wrong context rejected | PASS |  |
| OpenSSL 4.1.1 (byte-level) | SLH-DSA | SLH-DSA-SHA2-192f | tampered signature rejected | PASS |  |
| OpenSSL 4.1.1 (byte-level) | SLH-DSA | SLH-DSA-SHAKE-192f | keygen pk bytes | PASS |  |
| OpenSSL 4.1.1 (byte-level) | SLH-DSA | SLH-DSA-SHAKE-192f | keygen sk bytes | PASS |  |
| OpenSSL 4.1.1 (byte-level) | SLH-DSA | SLH-DSA-SHAKE-192f | signature bytes | PASS |  |
| OpenSSL 4.1.1 (byte-level) | SLH-DSA | SLH-DSA-SHAKE-192f | our sign -> their verify | PASS |  |
| OpenSSL 4.1.1 (byte-level) | SLH-DSA | SLH-DSA-SHAKE-192f | their sign -> our verify | PASS |  |
| OpenSSL 4.1.1 (byte-level) | SLH-DSA | SLH-DSA-SHAKE-192f | wrong context rejected | PASS |  |
| OpenSSL 4.1.1 (byte-level) | SLH-DSA | SLH-DSA-SHAKE-192f | tampered signature rejected | PASS |  |
| OpenSSL 4.1.1 (byte-level) | SLH-DSA | SLH-DSA-SHA2-256f | keygen pk bytes | PASS |  |
| OpenSSL 4.1.1 (byte-level) | SLH-DSA | SLH-DSA-SHA2-256f | keygen sk bytes | PASS |  |
| OpenSSL 4.1.1 (byte-level) | SLH-DSA | SLH-DSA-SHA2-256f | signature bytes | PASS |  |
| OpenSSL 4.1.1 (byte-level) | SLH-DSA | SLH-DSA-SHA2-256f | our sign -> their verify | PASS |  |
| OpenSSL 4.1.1 (byte-level) | SLH-DSA | SLH-DSA-SHA2-256f | their sign -> our verify | PASS |  |
| OpenSSL 4.1.1 (byte-level) | SLH-DSA | SLH-DSA-SHA2-256f | wrong context rejected | PASS |  |
| OpenSSL 4.1.1 (byte-level) | SLH-DSA | SLH-DSA-SHA2-256f | tampered signature rejected | PASS |  |
| OpenSSL 4.1.1 (byte-level) | SLH-DSA | SLH-DSA-SHAKE-256f | keygen pk bytes | PASS |  |
| OpenSSL 4.1.1 (byte-level) | SLH-DSA | SLH-DSA-SHAKE-256f | keygen sk bytes | PASS |  |
| OpenSSL 4.1.1 (byte-level) | SLH-DSA | SLH-DSA-SHAKE-256f | signature bytes | PASS |  |
| OpenSSL 4.1.1 (byte-level) | SLH-DSA | SLH-DSA-SHAKE-256f | our sign -> their verify | PASS |  |
| OpenSSL 4.1.1 (byte-level) | SLH-DSA | SLH-DSA-SHAKE-256f | their sign -> our verify | PASS |  |
| OpenSSL 4.1.1 (byte-level) | SLH-DSA | SLH-DSA-SHAKE-256f | wrong context rejected | PASS |  |
| OpenSSL 4.1.1 (byte-level) | SLH-DSA | SLH-DSA-SHAKE-256f | tampered signature rejected | PASS |  |
| OpenSSL 4.1.1 (byte-level) | SLH-DSA | SLH-DSA-SHA2-128s | all directions | SKIP | slow `s` parameter set; rerun with --slow (or PQCORE_INTEROP_SLOW=1) |
| OpenSSL 4.1.1 (byte-level) | SLH-DSA | SLH-DSA-SHAKE-128s | all directions | SKIP | slow `s` parameter set; rerun with --slow (or PQCORE_INTEROP_SLOW=1) |
| OpenSSL 4.1.1 (byte-level) | SLH-DSA | SLH-DSA-SHA2-192s | all directions | SKIP | slow `s` parameter set; rerun with --slow (or PQCORE_INTEROP_SLOW=1) |
| OpenSSL 4.1.1 (byte-level) | SLH-DSA | SLH-DSA-SHAKE-192s | all directions | SKIP | slow `s` parameter set; rerun with --slow (or PQCORE_INTEROP_SLOW=1) |
| OpenSSL 4.1.1 (byte-level) | SLH-DSA | SLH-DSA-SHA2-256s | all directions | SKIP | slow `s` parameter set; rerun with --slow (or PQCORE_INTEROP_SLOW=1) |
| OpenSSL 4.1.1 (byte-level) | SLH-DSA | SLH-DSA-SHAKE-256s | all directions | SKIP | slow `s` parameter set; rerun with --slow (or PQCORE_INTEROP_SLOW=1) |
| Dart pqcrypto (Dart 3.14.0 pqcrypto 0.5.0) | ML-KEM | ML-KEM-512 | keygen pk bytes | PASS |  |
| Dart pqcrypto (Dart 3.14.0 pqcrypto 0.5.0) | ML-KEM | ML-KEM-512 | keygen sk bytes | PASS |  |
| Dart pqcrypto (Dart 3.14.0 pqcrypto 0.5.0) | ML-KEM | ML-KEM-512 | encaps ct bytes | PASS |  |
| Dart pqcrypto (Dart 3.14.0 pqcrypto 0.5.0) | ML-KEM | ML-KEM-512 | encaps ss bytes | PASS |  |
| Dart pqcrypto (Dart 3.14.0 pqcrypto 0.5.0) | ML-KEM | ML-KEM-512 | our encaps -> their decaps | PASS |  |
| Dart pqcrypto (Dart 3.14.0 pqcrypto 0.5.0) | ML-KEM | ML-KEM-512 | their encaps -> our decaps | PASS |  |
| Dart pqcrypto (Dart 3.14.0 pqcrypto 0.5.0) | ML-KEM | ML-KEM-512 | implicit rejection agreement | PASS |  |
| Dart pqcrypto (Dart 3.14.0 pqcrypto 0.5.0) | ML-KEM | ML-KEM-512 | malformed pk rejection | PASS |  |
| Dart pqcrypto (Dart 3.14.0 pqcrypto 0.5.0) | ML-KEM | ML-KEM-768 | keygen pk bytes | PASS |  |
| Dart pqcrypto (Dart 3.14.0 pqcrypto 0.5.0) | ML-KEM | ML-KEM-768 | keygen sk bytes | PASS |  |
| Dart pqcrypto (Dart 3.14.0 pqcrypto 0.5.0) | ML-KEM | ML-KEM-768 | encaps ct bytes | PASS |  |
| Dart pqcrypto (Dart 3.14.0 pqcrypto 0.5.0) | ML-KEM | ML-KEM-768 | encaps ss bytes | PASS |  |
| Dart pqcrypto (Dart 3.14.0 pqcrypto 0.5.0) | ML-KEM | ML-KEM-768 | our encaps -> their decaps | PASS |  |
| Dart pqcrypto (Dart 3.14.0 pqcrypto 0.5.0) | ML-KEM | ML-KEM-768 | their encaps -> our decaps | PASS |  |
| Dart pqcrypto (Dart 3.14.0 pqcrypto 0.5.0) | ML-KEM | ML-KEM-768 | implicit rejection agreement | PASS |  |
| Dart pqcrypto (Dart 3.14.0 pqcrypto 0.5.0) | ML-KEM | ML-KEM-768 | malformed pk rejection | PASS |  |
| Dart pqcrypto (Dart 3.14.0 pqcrypto 0.5.0) | ML-KEM | ML-KEM-1024 | keygen pk bytes | PASS |  |
| Dart pqcrypto (Dart 3.14.0 pqcrypto 0.5.0) | ML-KEM | ML-KEM-1024 | keygen sk bytes | PASS |  |
| Dart pqcrypto (Dart 3.14.0 pqcrypto 0.5.0) | ML-KEM | ML-KEM-1024 | encaps ct bytes | PASS |  |
| Dart pqcrypto (Dart 3.14.0 pqcrypto 0.5.0) | ML-KEM | ML-KEM-1024 | encaps ss bytes | PASS |  |
| Dart pqcrypto (Dart 3.14.0 pqcrypto 0.5.0) | ML-KEM | ML-KEM-1024 | our encaps -> their decaps | PASS |  |
| Dart pqcrypto (Dart 3.14.0 pqcrypto 0.5.0) | ML-KEM | ML-KEM-1024 | their encaps -> our decaps | PASS |  |
| Dart pqcrypto (Dart 3.14.0 pqcrypto 0.5.0) | ML-KEM | ML-KEM-1024 | implicit rejection agreement | PASS |  |
| Dart pqcrypto (Dart 3.14.0 pqcrypto 0.5.0) | ML-KEM | ML-KEM-1024 | malformed pk rejection | PASS |  |
| Dart pqcrypto (Dart 3.14.0 pqcrypto 0.5.0) | ML-DSA | ML-DSA-44 | keygen pk bytes | PASS |  |
| Dart pqcrypto (Dart 3.14.0 pqcrypto 0.5.0) | ML-DSA | ML-DSA-44 | keygen sk bytes | PASS |  |
| Dart pqcrypto (Dart 3.14.0 pqcrypto 0.5.0) | ML-DSA | ML-DSA-44 | signature bytes | PASS |  |
| Dart pqcrypto (Dart 3.14.0 pqcrypto 0.5.0) | ML-DSA | ML-DSA-44 | our sign -> their verify | PASS |  |
| Dart pqcrypto (Dart 3.14.0 pqcrypto 0.5.0) | ML-DSA | ML-DSA-44 | their sign -> our verify | PASS |  |
| Dart pqcrypto (Dart 3.14.0 pqcrypto 0.5.0) | ML-DSA | ML-DSA-44 | wrong context rejected | PASS |  |
| Dart pqcrypto (Dart 3.14.0 pqcrypto 0.5.0) | ML-DSA | ML-DSA-44 | tampered signature rejected | PASS |  |
| Dart pqcrypto (Dart 3.14.0 pqcrypto 0.5.0) | ML-DSA | ML-DSA-65 | keygen pk bytes | PASS |  |
| Dart pqcrypto (Dart 3.14.0 pqcrypto 0.5.0) | ML-DSA | ML-DSA-65 | keygen sk bytes | PASS |  |
| Dart pqcrypto (Dart 3.14.0 pqcrypto 0.5.0) | ML-DSA | ML-DSA-65 | signature bytes | PASS |  |
| Dart pqcrypto (Dart 3.14.0 pqcrypto 0.5.0) | ML-DSA | ML-DSA-65 | our sign -> their verify | PASS |  |
| Dart pqcrypto (Dart 3.14.0 pqcrypto 0.5.0) | ML-DSA | ML-DSA-65 | their sign -> our verify | PASS |  |
| Dart pqcrypto (Dart 3.14.0 pqcrypto 0.5.0) | ML-DSA | ML-DSA-65 | wrong context rejected | PASS |  |
| Dart pqcrypto (Dart 3.14.0 pqcrypto 0.5.0) | ML-DSA | ML-DSA-65 | tampered signature rejected | PASS |  |
| Dart pqcrypto (Dart 3.14.0 pqcrypto 0.5.0) | ML-DSA | ML-DSA-87 | keygen pk bytes | PASS |  |
| Dart pqcrypto (Dart 3.14.0 pqcrypto 0.5.0) | ML-DSA | ML-DSA-87 | keygen sk bytes | PASS |  |
| Dart pqcrypto (Dart 3.14.0 pqcrypto 0.5.0) | ML-DSA | ML-DSA-87 | signature bytes | PASS |  |
| Dart pqcrypto (Dart 3.14.0 pqcrypto 0.5.0) | ML-DSA | ML-DSA-87 | our sign -> their verify | PASS |  |
| Dart pqcrypto (Dart 3.14.0 pqcrypto 0.5.0) | ML-DSA | ML-DSA-87 | their sign -> our verify | PASS |  |
| Dart pqcrypto (Dart 3.14.0 pqcrypto 0.5.0) | ML-DSA | ML-DSA-87 | wrong context rejected | PASS |  |
| Dart pqcrypto (Dart 3.14.0 pqcrypto 0.5.0) | ML-DSA | ML-DSA-87 | tampered signature rejected | PASS |  |
| Dart pqcrypto (Dart 3.14.0 pqcrypto 0.5.0) | SLH-DSA | SLH-DSA-SHA2-128f | keygen pk bytes | PASS |  |
| Dart pqcrypto (Dart 3.14.0 pqcrypto 0.5.0) | SLH-DSA | SLH-DSA-SHA2-128f | keygen sk bytes | PASS |  |
| Dart pqcrypto (Dart 3.14.0 pqcrypto 0.5.0) | SLH-DSA | SLH-DSA-SHA2-128f | signature bytes | PASS |  |
| Dart pqcrypto (Dart 3.14.0 pqcrypto 0.5.0) | SLH-DSA | SLH-DSA-SHA2-128f | our sign -> their verify | PASS |  |
| Dart pqcrypto (Dart 3.14.0 pqcrypto 0.5.0) | SLH-DSA | SLH-DSA-SHA2-128f | their sign -> our verify | PASS |  |
| Dart pqcrypto (Dart 3.14.0 pqcrypto 0.5.0) | SLH-DSA | SLH-DSA-SHA2-128f | tampered signature rejected | PASS |  |
| Dart pqcrypto (Dart 3.14.0 pqcrypto 0.5.0) | SLH-DSA | SLH-DSA-SHAKE-128f | keygen pk bytes | PASS |  |
| Dart pqcrypto (Dart 3.14.0 pqcrypto 0.5.0) | SLH-DSA | SLH-DSA-SHAKE-128f | keygen sk bytes | PASS |  |
| Dart pqcrypto (Dart 3.14.0 pqcrypto 0.5.0) | SLH-DSA | SLH-DSA-SHAKE-128f | signature bytes | PASS |  |
| Dart pqcrypto (Dart 3.14.0 pqcrypto 0.5.0) | SLH-DSA | SLH-DSA-SHAKE-128f | our sign -> their verify | PASS |  |
| Dart pqcrypto (Dart 3.14.0 pqcrypto 0.5.0) | SLH-DSA | SLH-DSA-SHAKE-128f | their sign -> our verify | PASS |  |
| Dart pqcrypto (Dart 3.14.0 pqcrypto 0.5.0) | SLH-DSA | SLH-DSA-SHAKE-128f | tampered signature rejected | PASS |  |
| Dart pqcrypto (Dart 3.14.0 pqcrypto 0.5.0) | SLH-DSA | SLH-DSA-SHA2-192f | keygen pk bytes | PASS |  |
| Dart pqcrypto (Dart 3.14.0 pqcrypto 0.5.0) | SLH-DSA | SLH-DSA-SHA2-192f | keygen sk bytes | PASS |  |
| Dart pqcrypto (Dart 3.14.0 pqcrypto 0.5.0) | SLH-DSA | SLH-DSA-SHA2-192f | signature bytes | PASS |  |
| Dart pqcrypto (Dart 3.14.0 pqcrypto 0.5.0) | SLH-DSA | SLH-DSA-SHA2-192f | our sign -> their verify | PASS |  |
| Dart pqcrypto (Dart 3.14.0 pqcrypto 0.5.0) | SLH-DSA | SLH-DSA-SHA2-192f | their sign -> our verify | PASS |  |
| Dart pqcrypto (Dart 3.14.0 pqcrypto 0.5.0) | SLH-DSA | SLH-DSA-SHA2-192f | tampered signature rejected | PASS |  |
| Dart pqcrypto (Dart 3.14.0 pqcrypto 0.5.0) | SLH-DSA | SLH-DSA-SHAKE-192f | keygen pk bytes | PASS |  |
| Dart pqcrypto (Dart 3.14.0 pqcrypto 0.5.0) | SLH-DSA | SLH-DSA-SHAKE-192f | keygen sk bytes | PASS |  |
| Dart pqcrypto (Dart 3.14.0 pqcrypto 0.5.0) | SLH-DSA | SLH-DSA-SHAKE-192f | signature bytes | PASS |  |
| Dart pqcrypto (Dart 3.14.0 pqcrypto 0.5.0) | SLH-DSA | SLH-DSA-SHAKE-192f | our sign -> their verify | PASS |  |
| Dart pqcrypto (Dart 3.14.0 pqcrypto 0.5.0) | SLH-DSA | SLH-DSA-SHAKE-192f | their sign -> our verify | PASS |  |
| Dart pqcrypto (Dart 3.14.0 pqcrypto 0.5.0) | SLH-DSA | SLH-DSA-SHAKE-192f | tampered signature rejected | PASS |  |
| Dart pqcrypto (Dart 3.14.0 pqcrypto 0.5.0) | SLH-DSA | SLH-DSA-SHA2-256f | keygen pk bytes | PASS |  |
| Dart pqcrypto (Dart 3.14.0 pqcrypto 0.5.0) | SLH-DSA | SLH-DSA-SHA2-256f | keygen sk bytes | PASS |  |
| Dart pqcrypto (Dart 3.14.0 pqcrypto 0.5.0) | SLH-DSA | SLH-DSA-SHA2-256f | signature bytes | PASS |  |
| Dart pqcrypto (Dart 3.14.0 pqcrypto 0.5.0) | SLH-DSA | SLH-DSA-SHA2-256f | our sign -> their verify | PASS |  |
| Dart pqcrypto (Dart 3.14.0 pqcrypto 0.5.0) | SLH-DSA | SLH-DSA-SHA2-256f | their sign -> our verify | PASS |  |
| Dart pqcrypto (Dart 3.14.0 pqcrypto 0.5.0) | SLH-DSA | SLH-DSA-SHA2-256f | tampered signature rejected | PASS |  |
| Dart pqcrypto (Dart 3.14.0 pqcrypto 0.5.0) | SLH-DSA | SLH-DSA-SHAKE-256f | keygen pk bytes | PASS |  |
| Dart pqcrypto (Dart 3.14.0 pqcrypto 0.5.0) | SLH-DSA | SLH-DSA-SHAKE-256f | keygen sk bytes | PASS |  |
| Dart pqcrypto (Dart 3.14.0 pqcrypto 0.5.0) | SLH-DSA | SLH-DSA-SHAKE-256f | signature bytes | PASS |  |
| Dart pqcrypto (Dart 3.14.0 pqcrypto 0.5.0) | SLH-DSA | SLH-DSA-SHAKE-256f | our sign -> their verify | PASS |  |
| Dart pqcrypto (Dart 3.14.0 pqcrypto 0.5.0) | SLH-DSA | SLH-DSA-SHAKE-256f | their sign -> our verify | PASS |  |
| Dart pqcrypto (Dart 3.14.0 pqcrypto 0.5.0) | SLH-DSA | SLH-DSA-SHAKE-256f | tampered signature rejected | PASS |  |
| Dart pqcrypto | SLH-DSA | SLH-DSA-SHA2-128s | all directions | SKIP | slow `s` parameter set; rerun with --slow (or PQCORE_INTEROP_SLOW=1) |
| Dart pqcrypto | SLH-DSA | SLH-DSA-SHAKE-128s | all directions | SKIP | slow `s` parameter set; rerun with --slow (or PQCORE_INTEROP_SLOW=1) |
| Dart pqcrypto | SLH-DSA | SLH-DSA-SHA2-192s | all directions | SKIP | slow `s` parameter set; rerun with --slow (or PQCORE_INTEROP_SLOW=1) |
| Dart pqcrypto | SLH-DSA | SLH-DSA-SHAKE-192s | all directions | SKIP | slow `s` parameter set; rerun with --slow (or PQCORE_INTEROP_SLOW=1) |
| Dart pqcrypto | SLH-DSA | SLH-DSA-SHA2-256s | all directions | SKIP | slow `s` parameter set; rerun with --slow (or PQCORE_INTEROP_SLOW=1) |
| Dart pqcrypto | SLH-DSA | SLH-DSA-SHAKE-256s | all directions | SKIP | slow `s` parameter set; rerun with --slow (or PQCORE_INTEROP_SLOW=1) |
| OpenSSL | ML-KEM | all | all | UNAVAILABLE | OpenSSL 4.1.1 at /tmp/pqinterop/openssl/bin/openssl: capability probe succeeded (`openssl list` matched: { 2.16.840.1.101.3.4.4.1, id-alg-ml-kem-512, ML-KEM-512, MLKEM512 } @ default; { 2.16.840.1.101.3.4.4.2, id-alg-ml-kem-768, ML-KEM-768, MLKEM768 } @ default; { 2.16.840.1.101.3.4.4.3, id-alg-ml-kem-1024, ML-KEM-1024, MLKEM1024 } @ default); byte-level interop rows are recorded separately by the peer adapter when one is built |
| OpenSSL | ML-DSA | all | all | UNAVAILABLE | OpenSSL 4.1.1 at /tmp/pqinterop/openssl/bin/openssl: capability probe succeeded (`openssl list` matched: { 2.16.840.1.101.3.4.3.17, id-ml-dsa-44, ML-DSA-44, MLDSA44 } @ default; { 2.16.840.1.101.3.4.3.18, id-ml-dsa-65, ML-DSA-65, MLDSA65 } @ default; { 2.16.840.1.101.3.4.3.19, id-ml-dsa-87, ML-DSA-87, MLDSA87 } @ default); byte-level interop rows are recorded separately by the peer adapter when one is built |
| OpenSSL | SLH-DSA | all | all | UNAVAILABLE | OpenSSL 4.1.1 at /tmp/pqinterop/openssl/bin/openssl: capability probe succeeded (`openssl list` matched: { 2.16.840.1.101.3.4.3.20, id-slh-dsa-sha2-128s, SLH-DSA-SHA2-128s } @ default; { 2.16.840.1.101.3.4.3.21, id-slh-dsa-sha2-128f, SLH-DSA-SHA2-128f } @ default; { 2.16.840.1.101.3.4.3.22, id-slh-dsa-sha2-192s, SLH-DSA-SHA2-192s } @ default; { 2.16.840.1.101.3.4.3.23, id-slh-dsa-sha2-192f, SLH-DSA-SHA2-192f } @ default; { 2.16.840.1.101.3.4.3.24, id-slh-dsa-sha2-256s, SLH-DSA-SHA2-256s } @ default; { 2.16.840.1.101.3.4.3.25, id-slh-dsa-sha2-256f, SLH-DSA-SHA2-256f } @ default; { 2.16.840.1.101.3.4.3.26, id-slh-dsa-shake-128s, SLH-DSA-SHAKE-128s } @ default; { 2.16.840.1.101.3.4.3.27, id-slh-dsa-shake-128f, SLH-DSA-SHAKE-128f } @ default; { 2.16.840.1.101.3.4.3.28, id-slh-dsa-shake-192s, SLH-DSA-SHAKE-192s } @ default; { 2.16.840.1.101.3.4.3.29, id-slh-dsa-shake-192f, SLH-DSA-SHAKE-192f } @ default; { 2.16.840.1.101.3.4.3.30, id-slh-dsa-shake-256s, SLH-DSA-SHAKE-256s } @ default; { 2.16.840.1.101.3.4.3.31, id-slh-dsa-shake-256f, SLH-DSA-SHAKE-256f } @ default); byte-level interop rows are recorded separately by the peer adapter when one is built |
| BoringSSL | ML-KEM | all | all | UNAVAILABLE | BoringSSL 0.0.0 at pkg-config boringssl: capability probe succeeded (library symbols contain MLKEM, ml_kem; headers mention MLKEM, ML_KEM, ml_kem; probed libraries: /tmp/pqinterop/boringssl/lib/libcrypto.a, /tmp/pqinterop/boringssl/lib/libssl.a); byte-level interop rows are recorded separately by the peer adapter when one is built |
| BoringSSL | ML-DSA | all | all | UNAVAILABLE | BoringSSL 0.0.0 at pkg-config boringssl: capability probe succeeded (library symbols contain MLDSA, ml_dsa; headers mention MLDSA, ML_DSA, ml_dsa; probed libraries: /tmp/pqinterop/boringssl/lib/libcrypto.a, /tmp/pqinterop/boringssl/lib/libssl.a); byte-level interop rows are recorded separately by the peer adapter when one is built |
| BoringSSL | SLH-DSA | all | all | UNAVAILABLE | BoringSSL 0.0.0 at pkg-config boringssl: capability probe succeeded (library symbols contain SLHDSA, slh_dsa; headers mention SLHDSA, SLH_DSA, slh_dsa; probed libraries: /tmp/pqinterop/boringssl/lib/libcrypto.a, /tmp/pqinterop/boringssl/lib/libssl.a); byte-level interop rows are recorded separately by the peer adapter when one is built |
| AWS-LC | ML-KEM | all | all | UNAVAILABLE | AWS-LC 5.19.0 at pkg-config aws-lc: capability probe succeeded (library symbols contain ml_kem; headers mention MLKEM; probed libraries: /tmp/pqinterop/aws-lc/lib/libcrypto.a, /tmp/pqinterop/aws-lc/lib/libssl.a); byte-level interop rows are recorded separately by the peer adapter when one is built |
| AWS-LC | ML-DSA | all | all | UNAVAILABLE | AWS-LC 5.19.0 at pkg-config aws-lc: capability probe succeeded (library symbols contain ml_dsa; headers mention MLDSA; probed libraries: /tmp/pqinterop/aws-lc/lib/libcrypto.a, /tmp/pqinterop/aws-lc/lib/libssl.a); byte-level interop rows are recorded separately by the peer adapter when one is built |
| AWS-LC | SLH-DSA | all | all | UNAVAILABLE | AWS-LC 5.19.0 at pkg-config aws-lc: capability probe succeeded (library symbols contain slh_dsa; headers mention no matching API; probed libraries: /tmp/pqinterop/aws-lc/lib/libcrypto.a, /tmp/pqinterop/aws-lc/lib/libssl.a); byte-level interop rows are recorded separately by the peer adapter when one is built |
| wolfSSL/wolfCrypt | ML-KEM | all | all | UNAVAILABLE | wolfSSL/wolfCrypt 5.9.6 at pkg-config wolfssl: capability probe succeeded (library symbols contain MlKem; headers mention MlKem, MLKEM, ML_KEM; probed libraries: /tmp/pqinterop/wolfssl/lib/libwolfssl.a); byte-level interop rows are recorded separately by the peer adapter when one is built |
| wolfSSL/wolfCrypt | ML-DSA | all | all | UNAVAILABLE | wolfSSL/wolfCrypt 5.9.6 at pkg-config wolfssl: capability probe succeeded (library symbols contain MlDsa; headers mention MlDsa, MLDSA, ML_DSA; probed libraries: /tmp/pqinterop/wolfssl/lib/libwolfssl.a); byte-level interop rows are recorded separately by the peer adapter when one is built |
| wolfSSL/wolfCrypt | SLH-DSA | all | all | UNAVAILABLE | wolfSSL/wolfCrypt 5.9.6 at pkg-config wolfssl: capability probe succeeded (library symbols contain SlhDsa; headers mention SlhDsa, SLHDSA, SLH_DSA; probed libraries: /tmp/pqinterop/wolfssl/lib/libwolfssl.a); byte-level interop rows are recorded separately by the peer adapter when one is built |
| liboqs | ML-KEM | all | all | UNAVAILABLE | liboqs (no version): pkg-config package `liboqs` is not usable: `pkg-config --modversion liboqs` exited with exit status: 1; stdout: (empty); stderr: Package liboqs was not found in the pkg-config search path. Perhaps you should add the directory containing `liboqs.pc' to the PKG_CONFIG_PATH environment variable Package 'liboqs', required by 'virtual:world', not found; no capability probe possible: peer not detected |
| liboqs | ML-DSA | all | all | UNAVAILABLE | liboqs (no version): pkg-config package `liboqs` is not usable: `pkg-config --modversion liboqs` exited with exit status: 1; stdout: (empty); stderr: Package liboqs was not found in the pkg-config search path. Perhaps you should add the directory containing `liboqs.pc' to the PKG_CONFIG_PATH environment variable Package 'liboqs', required by 'virtual:world', not found; no capability probe possible: peer not detected |
| liboqs | SLH-DSA | all | all | UNAVAILABLE | liboqs (no version): pkg-config package `liboqs` is not usable: `pkg-config --modversion liboqs` exited with exit status: 1; stdout: (empty); stderr: Package liboqs was not found in the pkg-config search path. Perhaps you should add the directory containing `liboqs.pc' to the PKG_CONFIG_PATH environment variable Package 'liboqs', required by 'virtual:world', not found; no capability probe possible: peer not detected |
