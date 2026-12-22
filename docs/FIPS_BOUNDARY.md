# FIPS 140-3 boundary

Status: **draft, not validated.** This document freezes the intended boundary
for the M1 work. It is not a Security Policy, is not evidence of validation,
and no certificate exists for any part of PQCore. Registry rows remain `draft`,
and nothing here claims side-channel resistance.

## 1. What the boundary is

For now the cryptographic boundary is **`pqcore-module` only**. A build of
that crate, together with the internal PQCore crates it links, is the module:

| Inside the boundary | Why |
| --- | --- |
| `pqcore-module` | Owns the lifecycle, integrity check, self-tests, approved-mode gating, service indicator, and public service API |
| `pqcore-types` | Shared contracts (`Error`, `Entropy`, `EntropyDeclaration`, `ServiceIndicator`, traits) |
| `pqcore-ct` | Constant-time comparison primitives used by the module |
| `pqcore-secret` | `SecretBytes` and volatile zeroization |
| `pqcore-hash` | SHA-2, SHA-3, SHAKE, and HMAC-SHA-256 |
| `pqcore-drbg` | HMAC_DRBG-SHA256 |
| `pqcore-registry` | Generated algorithm registry used for the service indicator |
| `pqcore-math` | Fixed-size arithmetic helpers used by ML-KEM and ML-DSA |
| `pqcore-mlkem` | ML-KEM-512/768/1024 |
| `pqcore-mldsa` | ML-DSA-44/65/87 |

No third-party crate is inside the boundary. The `pqcore-module` dependency
closure is the operational definition: if a crate is not in
`cargo tree -p pqcore-module`, it is outside.

## 2. What is inside

### Services

The service table is `docs/fips/services.md`. In summary:

- SHA-224/256/384/512, SHA-512/224, SHA-512/256, SHA3-224/256/384/512,
  SHAKE128/256, HMAC-SHA256.
- HMAC_DRBG-SHA256 instantiate, generate, reseed, and zeroize.
- ML-KEM-512/768/1024 key generation, encapsulation, and decapsulation.
- ML-DSA-44/65/87 key generation, signing, and verification.
- On-demand self-test and module zeroization.

Every cryptographic service returns a `ServiceOutput` whose indicator is
`Approved` only when the registry row for that algorithm is `approved` with
committed evidence. Every row is currently `draft`, so every indicator is
`NonApproved`. Services are reachable only through the `Operational` typestate
view, which exists only after the integrity check and self-tests pass.

The lifecycle state machine, the software integrity check (SHA-256 over an
`IntegrityRegion`), and error latching (`Error` is terminal in ABI 1) are also
inside.

### CASTs

`pqcore-module::self_test` runs **20** known-answer self-tests before any
service and on demand (`SELF_TEST_COUNT = 20`): the SHA-2 family (6), SHA-3
family (4), SHAKE128/256 (2), HMAC-SHA256 (1), HMAC_DRBG (1), ML-KEM-512/768/1024
(3), and ML-DSA-44/65/87 (3). A failure latches the error state and zeroizes the
DRBG. The exact table is `docs/fips/self-tests.md`.

### PCTs

Pairwise consistency tests run on key generation: ML-KEM encapsulate/
decapsulate with the new key pair, and ML-DSA sign/verify a fixed message with
the new key pair. A PCT failure latches the error state.

### Zeroization

`docs/ZEROIZATION.md` and `docs/fips/ssp.md` own the audit. Inside the boundary,
DRBG key/value state, seed material, ML-KEM work structures, and ML-DSA
signing scratch are held in zeroizing wrappers or cleared with volatile writes
on normal and error exits; `pqcore_module_zeroize` clears the module state
explicitly. HMAC pad buffers remain a documented residual risk, and no
zeroization guarantee is claimed for hardware copies, caches, or a key vault.

### Entropy declaration

The module does not contain an entropy source. A caller instantiates the DRBG
from a `pqcore_types::Entropy` implementation and must declare the source
(class and assessed min-entropy bits) with `EntropyDeclaration`; key generation
refuses without a sufficient declaration. Entropy health testing and
conditioning live in `pqcore-entropy`, which is outside the boundary (see
`docs/ENTROPY.md`). The declaration is an integrator statement, not an entropy
assessment.

## 3. What is outside

| Outside the boundary | Note |
| --- | --- |
| Firmware | `pqfirmware` lives in its own repository; it is the device firmware around the module, not the module |
| HAL | `pqforge_hal` and the `pqcore-hw-backend` / platform crates adapt hardware; they are not linked into the module |
| Foundry / durable authority | `pqfoundry` owns provisioning and the durable stateful-signature counter; the `pqcore-abi` reservation protocol is the interface to it |
| Non-approved algorithms | `pqcore-hqc`, `pqcore-fndsa`, their SIMD crates, and the planned FrodoKEM crates under `crates/algos/experimental` |
| FFI wrapper | `pqcore-ffi` is the C ABI adapter around the module; it marshals buffers and is not part of the cryptographic boundary |
| Entropy sources and adapters | `pqcore-entropy`, `pqcore-platform-*`, OS/TRNG/QRNG drivers and the physical source |
| Verifier and tooling | `pqverify`, `pqcore-ref`, `pqcore-vectors`, `xtask`, benchmarks, fuzz and Kani harnesses |
| Approved algorithms not linked yet | `pqcore-slhdsa`, `pqcore-lms`, `pqcore-xmss` are approved-algorithm implementations but are outside the current module build; stateful key generation and signing remain non-approved development features |

## 4. The non-approved exclusion rule

**No non-approved algorithm may enter an approved-mode build.**

Non-approved means an algorithm that is not part of the NIST approved set the
module targets, or whose registry row is not `approved` with committed
evidence. Today that is FN-DSA (FIPS 206 draft), HQC (FIPS 207 planned), and
FrodoKEM (no standard). They are isolated by construction:

1. They live in separate crates under `crates/algos/experimental/` (plus their
   own SIMD crates), never in `crates/module/`.
2. `pqcore-module` and `pqcore-ffi` have no dependency edge to them and no
   Cargo feature that could add one. There is nothing to switch on in an
   approved build.
3. The service indicator is driven by the registry, so an unregistered or
   non-approved algorithm cannot be reported as approved even if linked.
4. `scripts/check-approved-set.sh` builds the module and its C ABI wrapper,
   walks the resolved dependency graph, and fails if any non-approved
   algorithm crate appears. FrodoKEM names are reserved in that list before
   an implementation exists.

Adding such an algorithm to an approved-mode build would require a boundary
change, a registry row with evidence, and a new validation decision. It must
not be done with a feature flag.

## 5. Verification

```sh
scripts/check-approved-set.sh
```

The script is the executable form of this document. It runs from
`check-fast.sh` (and therefore the pre-commit loop) and can be run by hand
whenever the module dependency graph changes.

## 6. Not claimed

- No FIPS 140-3 validation, certification, or compliance.
- No CMVP-accepted integrity mechanism (open decision D-P4).
- No entropy assessment, SP 800-90B validation, or physical-source claim.
- No side-channel resistance; the CT scope is in `docs/CT_REVIEW.md` and
  `verification/ct/VARIABLE-TIME.md`.
- No claim about firmware, HAL, foundry, or any hardware outside this
  repository.
