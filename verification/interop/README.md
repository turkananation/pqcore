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
They are skipped by default and run with `--slow` (or `PQCORE_INTEROP_SLOW=1`);
the CI interop jobs pass `--slow`, so CI executes every set.

## Peers and availability

The harness probes each peer and records presence or absence with an exact
reason. It never fabricates a result for a missing library.

| Peer | Detection | Status on this host (2026-12-22) |
| --- | --- | --- |
| RustCrypto `ml-kem` 0.3.8, `ml-dsa` 0.1.3, `slh-dsa` 0.2.0 | pinned Cargo dependencies | always built |
| Dart `pqcrypto` 0.5.0 | `dart --version` plus `PQCORE_DART_PQCRYPTO_DIR` (or `PQCORE_DART_WORKSPACE_ROOT` containing `pqcrypto/`) | available: Dart 3.14.0, `pqcrypto` 0.5.0 at the checkout supplied through `PQCORE_DART_PQCRYPTO_DIR` |
| OpenSSL | `openssl version`, `openssl list -kem-algorithms`, `openssl list -signature-algorithms`; every candidate from `PQCORE_OPENSSL`, `PATH`, `/usr/local`, `/opt/homebrew`, `/usr/bin`, `/bin` is probed and the newest is selected (`PQCORE_OPENSSL` overrides the binary) | pinned 4.1.1 (`openssl-4.1.1`, commit `e6d19b7e`) built at `/tmp/pqinterop/openssl`; the distro 3.0.13 is also probed. Default provider exposes ML-KEM-512/768/1024, ML-DSA-44/65/87 and all 12 SLH-DSA sets. Byte-level adapter (all 12 SLH-DSA sets included): 123 PASS |
| BoringSSL | `pkg-config boringssl`; headers and `nm` symbols are probed per algorithm | pinned commit `44fd7610` built at `/tmp/pqinterop/boringssl`. Byte-level adapter (`PQCORE_BORINGSSL_DIR`): 35 PASS across ML-KEM-768/1024, ML-DSA-44/65/87, SLH-DSA-SHA2-128s and SLH-DSA-SHAKE-256f |
| AWS-LC | `pkg-config aws-lc`; headers and `nm` symbols are probed per algorithm | pinned v5.19.0 built at `/tmp/pqinterop/aws-lc`. Byte-level adapter (`PQCORE_AWS_LC_DIR`): 30 PASS across ML-KEM-512/768/1024 and ML-DSA-44/65/87. SLH-DSA is UNAVAILABLE because AWS-LC exposes no SLH-DSA NID or raw-key constructor |
| wolfSSL/wolfCrypt | `pkg-config wolfssl`; headers and `nm` symbols are probed per algorithm | source-built 5.9.6 at `/tmp/pqinterop/wolfssl` (the distro 5.6.6 is also installed; `PKG_CONFIG_PATH` selects 5.9.6). Byte-level adapter (`PQCORE_WOLFSSL_DIR`): 40 PASS across ML-KEM-512/768/1024, ML-DSA-44/65/87, SLH-DSA-SHAKE-128s and SLH-DSA-SHAKE-256f |
| liboqs | `pkg-config liboqs`; headers and `nm` symbols are probed per algorithm | not installed on this host |

Capability is probed per peer **and per algorithm**, never inferred from a
package name: a peer can be installed while one algorithm is missing. OpenSSL,
BoringSSL, AWS-LC and wolfSSL each have a byte-level adapter (`PQCORE_*_DIR`,
below), and their native capability rows are reported separately from the
adapter rows. A peer without an adapter (liboqs) still records its capability
probe as UNAVAILABLE with that distinction - never as a pass. Native adapters
use the peer's own API: seeded key generation where the peer exposes one
(BoringSSL, wolfSSL), and raw-key import for AWS-LC, which has no seeded
keygen entry point for these algorithms.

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

The distro OpenSSL is too old for PQ interop, and AWS-LC, BoringSSL and wolfSSL
are not current in the distro. Build the pinned sources into a local prefix;
nothing is installed system-wide and no path depends on a home directory. This
run used `/tmp/pqinterop`:

```bash
# Go is required by the AWS-LC and BoringSSL builds.
packaging/interop/install.sh all --prefix /tmp/pqinterop
export PKG_CONFIG_PATH="/tmp/pqinterop/aws-lc/lib/pkgconfig:/tmp/pqinterop/boringssl/lib/pkgconfig:/tmp/pqinterop/wolfssl/lib/pkgconfig"
```

The same script builds the pinned OpenSSL 4.1.1 (tag `openssl-4.1.1`, commit
`e6d19b7ea82019f3b12f1dc6c291e4d7bda36e39`). Point both the CLI probe and the
byte-level adapter at it:

```bash
export PQCORE_OPENSSL="/tmp/pqinterop/openssl/bin/openssl"
export PQCORE_OPENSSL_DIR="/tmp/pqinterop/openssl"   # byte-level adapter
```

The native byte-level adapters are selected the same way (only one adapter may
be configured per build, because the peers all install OpenSSL-compatible
library names):

```bash
export PQCORE_BORINGSSL_DIR=/tmp/pqinterop/boringssl
export PQCORE_AWS_LC_DIR=/tmp/pqinterop/aws-lc
export PQCORE_WOLFSSL_DIR=/tmp/pqinterop/wolfssl
```

wolfSSL is built by the same script (pinned 5.9.6, standardized ML-KEM,
ML-DSA and SLH-DSA enabled); `install.sh wolfssl --prefix /tmp/pqinterop`
reproduces it alone.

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

Executed 2026-12-22 on x86_64 Linux (Ubuntu 24.04), one adapter per process
because the native peers all install OpenSSL-compatible library names:

- **OpenSSL 4.1.1** - tag `openssl-4.1.1`, commit
  `e6d19b7ea82019f3b12f1dc6c291e4d7bda36e39`, built at
  `/tmp/pqinterop/openssl`; byte-level adapter linked through
  `PQCORE_OPENSSL_DIR`.
- **BoringSSL** - commit `44fd7610cb31e1be32736ed9028073f446cc6976` at
  `/tmp/pqinterop/boringssl`; byte-level adapter through `PQCORE_BORINGSSL_DIR`.
- **AWS-LC** - v5.19.0 at `/tmp/pqinterop/aws-lc`; byte-level adapter through
  `PQCORE_AWS_LC_DIR` (raw-key import: AWS-LC has no seeded keygen entry point).
- **wolfSSL/wolfCrypt** - 5.9.6 at `/tmp/pqinterop/wolfssl` (the distro 5.6.6
  is also installed); byte-level adapter through `PQCORE_WOLFSSL_DIR`.
- **Dart** 3.14.0 / `pqcrypto` 0.5.0, checkout supplied through
  `PQCORE_DART_PQCRYPTO_DIR`.
- **RustCrypto** `ml-kem` 0.3.8, `ml-dsa` 0.1.3, `slh-dsa` 0.2.0.

Every adapter case executed, including all SLH-DSA `s` sets for OpenSSL and
the Dart/RustCrypto peers. A single-process run with the full peer set took
830 s (13m50s) on this 4-core host before the native adapters were added; the
CI interop jobs use a 120-minute timeout for the source builds plus the runs.
UNAVAILABLE rows carry their exact version and probe reason and are never
counted as a pass. Interop is functional evidence only, not validation; see
the FIPS boundary above.

| Peer | Version / pin | Path | Probe / adapter | Result |
| --- | --- | --- | --- | --- |
| OpenSSL | 4.1.1 (`openssl-4.1.1`) | `/tmp/pqinterop/openssl` | byte-level adapter | 123 PASS |
| BoringSSL | commit `44fd7610` | `/tmp/pqinterop/boringssl` | byte-level adapter | 35 PASS |
| AWS-LC | 5.19.0 | `/tmp/pqinterop/aws-lc` | byte-level adapter | 30 PASS; SLH-DSA 1 UNAVAILABLE (no API) |
| wolfSSL/wolfCrypt | 5.9.6 | `/tmp/pqinterop/wolfssl` | byte-level adapter | 40 PASS |
| Dart `pqcrypto` | 0.5.0 / Dart 3.14.0 | `PQCORE_DART_PQCRYPTO_DIR` | line protocol | 117 PASS |
| RustCrypto `ml-kem` | 0.3.8 | Cargo | byte-level | 27 PASS |
| RustCrypto `ml-dsa` | 0.1.3 | Cargo | byte-level | 21 PASS |
| RustCrypto `slh-dsa` | 0.2.0 | Cargo | byte-level | 84 PASS (all 12 sets) |
| liboqs | not installed | - | capability probe | 3 UNAVAILABLE |

Per-algorithm coverage for the byte-level peers: ML-KEM-512/768/1024 and
ML-DSA-44/65/87 for OpenSSL, Dart, RustCrypto and the native adapters where
the peer exposes the set; SLH-DSA covers all 12 SHA2/SHAKE 128/192/256 `s`/`f`
sets for OpenSSL, Dart and RustCrypto, SHA2-128s and SHAKE-256f for BoringSSL,
SHAKE-128s and SHAKE-256f for wolfSSL, and no set for AWS-LC. Directions
include both cross implementations plus byte equality where the peer's
signing is deterministic, implicit rejection, malformed public keys,
wrong-context and tampered-signature negatives. No parameter set exposed by a
peer is skipped.

### Full matrix

The harness prints the complete implementation x algorithm x parameter set x
direction matrix and writes it to `target/interop-matrix.md` and
`target/interop-matrix.json`. The Interop workflow uploads both per peer and
the merged `interop-matrix` artifact. The table is generated from the run and
is deliberately not copied here, where it would go stale.
