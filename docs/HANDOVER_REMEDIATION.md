# Handover remediation record (2026-12-23)

Source handover: `/tmp/opencode/PQCORE_HANDOVER.md` (static review, no code
compiled). This record re-verifies every finding against the current checkout
and records what was changed.

- **Snapshot:** `d4faf2d64b6c0076e4746f98520ef8a9c0010293` (2026-12-23).
- **Method:** locate the code, classify the finding, run the relevant builds
  and tests, and write a probe where the finding is behavioural.
- **Claim boundary:** nothing here is a FIPS validation. The registry rows are
  still `draft` and the module is not validated.

## Status summary

| # | Finding | Status | Owner decision implemented |
| --- | --- | --- | --- |
| P0-A | Parent OTS key signs many digests | **FIXED (representation adapted)** | Cache parent signature (see note) |
| P0-B | Bottom tree repeats across parent leaves | **FIXED** | Derive child seed/I from parent |
| P1-1 | Integrity test is caller-supplied | **PARTIAL** | Embedded digest + self-test first |
| P1-2 | No fork detection in the DRBG | **FIXED** | Fail closed on process change |
| P1-3 | Kotlin/Swift expose no initialization | **FIXED (source)** | Expose init calls |
| P1-4 | One global mutex for every operation | **FIXED** | Per-handle `Arc<Mutex<Module>>` |
| P2-5 | `TestMock` 256 bits passes the keygen gate | **FIXED** | Reject outside test builds |
| P2-6 | Failed reseed leaves the module operational | **FIXED** | Latch terminal error |
| P2-7 | LMS signing not behind a Cargo feature | **FIXED** | Non-default `signing` feature |
| P2-8 | README claims no intrinsics | **FIXED** | Corrected |
| P2-9 | `Journal::open` accepts an older authentic record | **FIXED (documentation + test)** | Document counter, add test |
| P2-10 | No pre-hash strength check | **OPEN** | Blocked by ACVP corpus conflict |
| P2-11 | SHA-2 digests not wiped | **FIXED** | Zeroize after copy |
| P2-12 | SLH-DSA not in module/C ABI | **PARTIAL** | SLH-DSA-SHA2-128f wired |
| P2-13 | No fault countermeasure in SLH-DSA signing | **FIXED** | Redundant recompute-and-compare |
| PERF-1 | Batch kernels never used by the algorithm | **OPEN** | Plan recorded below |
| PERF-2 | Padded `PK.seed` block rehashed per call | **OPEN** | Plan recorded below |

## P0 - HSS one-time key reuse

### P0-A: parent re-signs the child key on every signature

- **Decision:** cache the parent signature. **Adaptation:** the journal
  persists `C`, the child public key, and a SHA-256 commitment to the parent
  signature instead of the full signature bytes. The first implementation
  stored the full signature per level; that needs about 66 KiB per entry slot
  and pushed the default 2 MiB test-thread stack to overflow (the
  `second_writer_is_rejected` test aborted until `RUST_MIN_STACK` was raised
  to 3 MiB). This crate is `no_std` and allocation is forbidden by
  `scripts/check-no-alloc.sh`, so the full-signature journal is not viable
  without a multi-MiB stack. Persisting `C` keeps the required property -
  **the parent OTS key always hashes the same digest** - because the LM-OTS
  digest is `H(I || q || D_MESG || C || M)` and `C` is never regenerated.
  Release recomputes the signature deterministically from `C` and compares it
  with the persisted commitment, so a fault during recomputation is detected.
  This deviation from "persist signature+public key" needs owner sign-off.
- **Change:**
  - `crates/algos/pqcore-lms/src/hss.rs`: `HssKeys` (per-index derivation),
    `prepare_cache`, `sign_with_cache`, `check_cache`, cache entry
    `prefix || child public key || C || commitment`.
  - `crates/algos/pqcore-lms/src/state.rs`: journal v2 (`PQC-HBS2`) with the
    parent cache in the HMAC-tagged record; `HssSigner` now holds one root
    identifier and seed; reserve prepares the cache for the next index before
    advancing; release uses the reserved cache and fails closed.
  - `crates/algos/pqcore-lms/src/traversal.rs`: `rekey` discards the cached
    tree when the derived bottom key changes.
- **Test:** `crates/algos/pqcore-lms/tests/hss_reuse.rs`
  (`one_ots_key_never_signs_two_digests`, two levels of height 1, all four
  messages, every `(I, leaf)` must map to one digest, bottom public keys must
  differ). It failed before the change with
  `OTS key (I=[01, 00, 00, 00], q=0) signed 2 distinct digests`.
- **Evidence:** `cargo test -p pqcore-lms --features signing --test hss_reuse`
  passes after the change (see the final run section).

### P0-B: child tree repeats after a parent rollover

- **Decision:** derive each child seed and identifier from
  `(parent seed, parent I, parent level, parent leaf)` with domain separation,
  level by level.
- **Change:** `hss::derive_child` uses the domains
  `PQCore-HSS-v2-child-seed` / `PQCore-HSS-v2-child-id` over
  `parent_seed || parent_id || level || leaf` with the level's LMS hash.
  `HssKeys::derive` walks the whole prefix, so the bottom tree depends on every
  parent leaf above it. The traversal cache is rekeyed when the derived bottom
  key changes.
- **Test:** the same `hss_reuse` test asserts the two bottom public keys differ
  and that every bottom `(I, leaf)` maps to one digest. The earlier probe
  (out of tree) had shown the level-0 child public key was byte-identical for
  all four signatures before the change.
- **Traversal sub-claim:** the handover's "rebuild the traversal cache when the
  bottom tree changes" was already true in this snapshot
  (`LmsTraversal::configure` rebuilds when the tree number changes); the bug
  was that the rebuilt tree had the same contents. `rekey` now also drops the
  cache when the derived key material changes.

### Existing keys: retirement and reissue

The journal magic and version changed (`PQC-HBS1`/v1 to `PQC-HBS2`/v2) and
the child-tree derivation changed, so old keys cannot be read or continued.
Procedure for any deployment that ever signed with a multi-level HSS key:

1. Stop the signer and remove the old journal from service. Do not import it
   into the v2 code: `Journal::open` rejects the old magic.
2. Destroy the old key material and device binding according to the site key
   management policy (the old records are HMAC-authenticated but not
   rollback-resistant).
3. Provision a fresh v2 key: generate a new root identifier and seed from an
   approved entropy source, then `HssSigner::provision`.
4. Reissue the trust anchor (the top-level LMS public key) to every verifier
   and publish the new key identifier.
5. Record the retirement in the site audit log; old signatures remain
   verifiable against the old public key but the key must never sign again.

No test keys or checked-in HSS signing vectors needed regeneration: the LMS/HSS
ACVP and RFC vectors are verification vectors, and verification is unchanged.

## P1

### P1-1: integrity test is caller-supplied - PARTIAL

- **Change:** `Module::integrity_check` now runs the SHA-256 CAST
  (`self_test::integrity_algorithm_self_test`) before hashing; `pqcore-ffi`
  embeds `PQCORE_INTEGRITY_DIGEST` at build time (empty by default, which
  fails closed), locates its own image with `std::env::current_exe()`, and
  exposes `pqcore_module_integrity_check_embedded(handle)` with no
  caller-supplied expected digest.
- **Test:** `pqcore-ffi/tests/ffi_roundtrip.rs`
  `embedded_integrity_check_fails_closed_without_a_provisioned_digest`.
- **Residual:** the digest is still a whole-image digest provisioned by the
  build pipeline, not a signed digest over linker-section markers, and a
  self-referential digest needs a two-stage build or section-level
  measurement. CMVP acceptance remains open decision D-P4. The
  platform-std/wasm/bare-metal adapters still take the expected digest from
  their embedder.

### P1-2: fork detection in the DRBG - FIXED

- **Change:** `HmacDrbg` records the process identity at instantiation and
  checks it on every `generate` and `reseed`; a process probe is installed by
  `pqcore_module_create` (`std::process::id`). A changed identity fails closed
  with `InvalidState`.
- **Tests:** `pqcore-drbg/tests/drbg.rs::process_change_fails_closed` (probe
  simulation) and `pqcore-ffi/tests/process.rs` (real `fork` through
  `Command::pre_exec`: the child must fail closed, asserted by exit code 42).
- **Residual:** the probe is optional for embedders that do not install one;
  `pqcore-module` installs it via the FFI only.

### P1-3: Kotlin/Swift initialization - FIXED (source)

- **Change:** `packaging/android/kotlin/com/pqcore/Pqcore.kt` and
  `packaging/android/jni/pqcore_jni.c` now expose `integrityCheck`,
  `selfTest`, `instantiateDrbg`, `reseed`, and `finalizeModule`;
  `packaging/ios/Pqcore.swift` exposes the same methods. The Security
  framework import and the `SecRandomCopyBytes` callback are guarded with
  `#if canImport(Security)` so the wrapper can be type-checked off Apple
  platforms.
- **Kotlin evidence:** Temurin JDK `21.0.13.1+2` and `kotlinc-jvm 2.1.0`
  (installed under `/tmp/opencode/toolchains` without sudo) compile the
  facade: `kotlinc packaging/android/kotlin/com/pqcore/Pqcore.kt -d <out>`
  exits 0 and emits `com/pqcore/Pqcore.class`.
- **Swift evidence:** swift.org Linux toolchain `swift-6.0.3-RELEASE`
  (Ubuntu 24.04 build) type-checks the wrapper against the generated C header:
  `swiftc -typecheck -Xcc -fmodule-map-file=<PQCore.modulemap> packaging/ios/Pqcore.swift`
  exits 0. The `Security` callback is excluded on Linux by `#if canImport(Security)`.
- **Residual:** the JNI C shim needs the Android NDK to compile, and no
  Android or Apple device test is possible here.

### P1-4: global mutex - FIXED

- **Change:** `pqcore-ffi/src/handle.rs` now stores
  `Arc<Mutex<Module>>` per slot. The table lock is held only for lookup or
  insert; the operation runs under the per-handle lock. `destroy` removes the
  slot (invalidating the generation) and then waits for the module lock, so an
  in-flight operation finishes and no new one can start.
- **Tests:** `handle.rs` unit tests
  (`handles_have_independent_locks`, `destroy_invalidates_the_handle`) and the
  existing `threading.rs` concurrency test.

## P2/P3

| Finding | Change and test | Status |
| --- | --- | --- |
| P2-5 `TestMock` | `EntropyDeclaration::is_sufficient_for_keygen` refuses `TestMock` unless the non-default `test-entropy` feature is on (`pqcore-types`, forwarded by `pqcore-module`). The ABI constant stays. Module tests use `OsCsprng`; `test_mock_entropy_is_rejected_for_keygen` and the feature-gated acceptance test cover both sides. | FIXED |
| P2-6 failed reseed | `Operational::reseed` latches through `Module::fail` on any entropy or DRBG error. Test: `lifecycle.rs::failed_reseed_latches_the_error_state`. | FIXED |
| P2-7 LMS feature | `pqcore-lms` has a non-default `signing` feature that gates `state` (and `pqcore-abi` is optional). Verification and the stateless primitives stay available. The state tests and the P0 regression declare `#![cfg(feature = "signing")]`; the Kani level-counter harness is gated the same way. | FIXED |
| P2-8 README | Corrected the "No intrinsics" sentence: five SIMD backends carry isolated AVX2/NEON intrinsics. `scripts/check-unsafe.sh` already allowlists those five crates and passes, so the unsafe inventory needed no change. | FIXED |
| P2-9 rollback | `Journal::open` documents that rollback resistance is the external reservation authority's duty. `tests/state.rs::restored_snapshot_reopens_but_the_counter_blocks_signing` restores an older authentic record, reopens it, and shows the monotonic authority rejects the next reservation. | FIXED (doc + test) |
| P2-10 pre-hash strength | Not enforced. The checked-in NIST ACVP corpus deliberately pairs SHA2-224/SHA3-224/SHAKE-128 with 128/192/256-bit sets (for example tcId 8/10/19 on SLH-DSA-SHA2-128f), so rejecting them in `hash_sign`/`hash_verify` would fail the required 1248-vector run. The FIPS 205 decision belongs at a HashSLH-DSA service boundary, which does not exist yet. | OPEN |
| P2-11 zeroize | Both SHA-2 branches of `tweakable` and `hmac_parts` now zeroize the full digest after copying. Existing SLH-DSA vectors cover the output. | FIXED |
| P2-12 SLH-DSA | SLH-DSA-SHA2-128f is in `pqcore-module` (keygen/sign/verify with pairwise consistency), the C ABI (`pqcore_slhdsa128f_*`), and the module CAST list (now 21). Test: `ffi_roundtrip.rs::slhdsa_128f_services_roundtrip_through_the_c_abi`. The other eleven parameter sets are not wired. | PARTIAL |
| P2-13 fault injection | `engine::sign` runs the secret-dependent signing twice and compares the encodings (`n..len`), zeroizes on mismatch, and returns an internal fault error. Test: `pqcore-slhdsa/tests/fault.rs` corrupts every kernel output of the second pass through a delegating kernel and requires an error. | FIXED |

## Performance gaps

### PERF-1: route WOTS+/tree/FORS through the batch kernels - OPEN

`wots::chain` still calls `kernel.f` per step, and `xmss`/`fors` call
`kernel.h`/`kernel.f` per node, so `wots_chain_batch`, `tree_hash_batch`, and
`fors_leaf_batch` are only exercised by tests, benchmarks, and the SIMD/HW
backends. The fix is a call-graph refactor (derive all WOTS secrets first,
then one batch call per WOTS key; batch FORS leaves; batch tree levels). It was
not attempted in this run because it touches signing, verification, and every
kernel backend, and the SLH-DSA ACVP and differential vectors would have to be
re-run in full. No output changes are expected, but it is not verifiable
inside the remaining budget.

### PERF-2: cache the padded `PK.seed` block - OPEN

Every SHA-2 `F`/`H`/`T`/`PRF` call absorbs `PK.seed || zeros` to exactly one
full block before the address and message, so the first compression is
recomputed each time. Fixing it needs (a) a resumable or cloneable hash state
in `pqcore-hash` (`Sha256`/`Sha512` currently have neither) and (b) a single
persistent `Hashes` instance threaded through the SLH-DSA kernel trait, which
today constructs `Hashes` per call. That is an API redesign across the
algorithm and all backends; it was not attempted here. Measurement plan once
implemented: Callgrind instruction counts for `slhdsa_bench` before and after
on the same case.

## Verification in this run

Filled in from the final runs; commands are the repository's own.

| Gate | Command | Result |
| --- | --- | --- |
| Format | `cargo fmt --all -- --check` | pass |
| Clippy | `cargo clippy --workspace --all-targets --locked --offline -- -D warnings` | pass |
| Unsafe inventory | `scripts/check-unsafe.sh` | pass |
| Changed crates | `cargo test -p pqcore-drbg -p pqcore-types -p pqcore-module -p pqcore-ffi --locked --offline` | pass: drbg 8, types 5, module lifecycle 7 and ML-KEM/ML-DSA services 8, FFI 2+3+5+10+2+1+1 (roundtrip 10 includes the SLH-DSA C ABI case) |
| SLH-DSA | `cargo test -p pqcore-slhdsa --locked --offline` | pass: API 6 (incl. pre-hash roundtrip), fault 1, metadata 2, params 1, plus the crate's hash/kernel unit tests; ACVP re-run recorded below |
| LMS with signing | `cargo test -p pqcore-lms --features signing --locked --offline` | pass: state 10 (incl. `state_never_reuses_under_crash`, `hss_carry_signs_parent_once`, `restored_snapshot_reopens_but_the_counter_blocks_signing`), `hss_reuse` 1, HSS roundtrip 1, RFC 8554/9858 2, codec 3, metadata 1 |

The full `cargo test --workspace --all-targets` invocation was started but hit the
one-hour command cap in this shared environment before it printed a summary
(another session's cargo job was competing for the target lock). Grouping was
used instead; no result is reported that was not observed.

## Open items

- P2-10: needs an owner decision on where the FIPS 205 pre-hash strength rule
  is enforced given the ACVP corpus.
- PERF-1 and PERF-2: deferred with the plans above.
- P1-1: section-level/signed integrity measurement and the CMVP mechanism.
- P2-12: the remaining eleven SLH-DSA parameter sets.
- P1-3: wrappers not compiled on this host.

## Items needing owner approval

1. The P0-A representation adaptation (persisted `C` + commitment instead of
   the full parent signature).
2. The P0 key-retirement and trust-anchor reissue procedure above.
3. Whether to enforce the P2-10 pre-hash strength rule at the cost of the
   weak-pre-hash ACVP cases.
4. The scope of the SLH-DSA C ABI (one set now, eleven remaining).
