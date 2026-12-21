# pqcore-hqc

Experimental HQC (planned FIPS 207) for the three parameter sets, outside the
PQCore cryptographic boundary.

No claim of validation, certification, constant-time security, or a particular
decoding failure rate is made. The registry rows (`HQC-128`, `HQC-192`,
`HQC-256`) stay `draft`. FIPS 207 is not public; this crate follows HQC
specification v5.1 (2026-11-09).

## Parameter sets

The registry names are kept for `AlgId` consistency; the specification calls
the same sets HQC-1, HQC-3, and HQC-5.

| Marker | Registry name | Spec name | `n` | `ek` | `dk` | `ct` | `ss` |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: |
| `Hqc128` | HQC-128 | HQC-1 | 17 669 | 2 241 | 32 | 4 433 | 32 |
| `Hqc192` | HQC-192 | HQC-3 | 35 851 | 4 514 | 32 | 8 978 | 32 |
| `Hqc256` | HQC-256 | HQC-5 | 57 637 | 7 237 | 32 | 14 421 | 32 |

The decapsulation key is the 32-byte `seedKEM`. Decapsulation re-derives
`seedPKE = SHAKE256(seedKEM || k/8)`, re-runs the PKE key generation, and
re-encrypts; there is no persistent expanded-key cache.

## API

`Hqc128`, `Hqc192`, and `Hqc256` each expose:

- `keygen_derand(&[u8; 32]) -> Result<(EncapsulationKey, SecretBytes<32>)>`
- `encaps_derand(&EncapsulationKey, &[u8; k/8], &[u8; 16]) -> Result<(Ciphertext, SecretBytes<32>)>`
- `decaps(&SecretBytes<32>, &Ciphertext) -> Result<SecretBytes<32>>`
- `validate_encapsulation_key`, `validate_decapsulation_key`, `validate_ciphertext`
- `pairwise_check`

Each marker also exposes `#[doc(hidden)]` backend hooks
(`keygen_derand_with_kernel`, `encaps_derand_with_kernel`,
`decaps_with_kernel`) that take an `HqcKernel`. With `PortableHqcKernel` they
return exactly the bytes of the corresponding public method; they exist so a
SIMD or hardware backend can be differentially tested through the full
engine.

They also implement the `Kem` trait (`keygen`, `encaps`, `decaps`). Invalid
ciphertexts are implicitly rejected: decoding failure or a re-encryption
mismatch selects `K_bar = J(H(ek) || sigma || cKEM)` with a masked select, never
an error. Errors are reserved for malformed lengths and internal failures.

Encapsulation keys are `seed || s` and ciphertexts are `u || v || salt`.
Specification v5.1 defines no canonical padding rule for `s`, `u`, or `v`, so
validation is length-based; parsing masks the unused high bits of the last
byte so every decoded value is an element of `R`.

## Engineering properties

- `no_std`, allocation-free, `forbid(unsafe_code)`, no `unwrap`, `expect`,
  `panic`, or unchecked indexing in library paths.
- Little-endian byte representation independent of host endianness.
- Integer and bit arithmetic only; no floating point.
- Every secret buffer is a `SecretBytes` container or is zeroized on drop; the
  multiplication workspace is volatile-zeroized.

### Timing behavior

Branchless for a fixed public input length:
polynomial multiplication and reduction, XOR/rotate/truncate, RM encode,
ExpandAndSum, the Hadamard transform, the masked peak search, GF(2^8)
multiplication/inversion, RS syndromes, the masked Berlekamp-Massey/Chien/Forney
decoder, and the final re-encryption comparison and key select. This is a
source-level property, not a side-channel proof.

The one intentional variable-time path is `SampleSupport1`, the uniform
fixed-weight rejection sampler used in key generation and decapsulation key
expansion: its loop count depends on the secret XOF output. This is the
sampler the specification requires. The non-rejecting sampler used during
encapsulation has fixed loop bounds.

No timing proof is recorded for this crate. Dynamic CT evidence is limited to
the kernel scenarios gated in `scripts/check-ctgrind.sh` (`hqc-kernel`,
`hqc-simd`, `hqc-hw-software`) and the Callgrind Ir/Bc/Bi comparisons gated in
`scripts/check-ct-counts.sh` (`hqc-kernel`, `hqc-simd-kernel`); both are
evidence for exercised inputs, not a proof. Valgrind memcheck over the full
HQC-128 corpus path (keygen, encaps, decaps) reported no memory errors. The
2026-12-21 multi-target disassembly review found that LLVM had turned the
branchless mask in `gf256::mul` into a bit-test branch chain inside the RS
decoder; the mask now passes through `pqcore_ct::optimization_barrier` and the
re-disassembly shows no such branch (see `docs/CT_REVIEW.md`).

## Tests

- Official KATs: all 100 records of `testdata/hqc/hqc-{1,3,5}` (300 records)
  for keygen, encapsulation, and decapsulation, byte-comparing `pk`, `sk`,
  `ct`, and `ss`. In an unoptimized build the three corpus suites are
  `#[ignore]`d by design; `--release` runs them.
- Intermediate-value oracle for HQC-1 key generation and sampling and for
  HQC-1/3/5 encryption, pinned to the upstream `intermediates_values` files.
- Unit and property tests for GF(2^8), polynomial multiplication (Karatsuba
  against schoolbook at many sizes including the HQC-5 size), RM/RS codecs
  with up to `t1` errors, roundtrips, tamper/implicit-rejection, validation,
  and pairwise consistency.
- SIMD and hardware-boundary differential tests: every kernel operation of
  `pqcore-hqc-simd` and of `HwHqcKernel<SoftwareHqcAccelerator>` matches
  `PortableHqcKernel` for all three parameter sets over edge inputs; the
  masked accelerator representation is rejected. The HQC-128 KEM entry points
  are also compared through both kernels (identical `ek`, `dk`, `ct`, and
  `ss`).
- `no_std` builds for bare-metal (`riscv32imac`, `thumbv7em`), `wasm32`,
  `aarch64`, and big-endian `s390x` targets.
- Fuzz targets `hqc_keygen`, `hqc_encaps`, and `hqc_decaps` in
  `verification/fuzz`; ten-second campaigns ran without crashes (20, 28, and
  175 executions; HQC operations are expensive).
- Kani 0.68.0 with `-Z stubbing`: five bounded harnesses verified
  (`mul_by_monomial_rotates`, `truncate_bounds`, `rotate_is_involution`,
  `write_support_exact_weight`, `length_validation_never_panics`). Three were
  removed as intractable within 300 s each: the Hadamard self-inverse property
  at the fixed 128 points, the duplicated-RM roundtrip, and the 128-way peak
  search.

## Benchmarks

`cargo bench -p pqcore-hqc` runs an informational wall-clock benchmark
(`benches/kem.rs`) for key generation, encapsulation, and decapsulation of the
three sets. No result gates CI.

## Stack usage

Measured with `examples/stack_probe.rs` (release, x86_64-unknown-linux-gnu):
the smallest thread stack on which one operation completes, bisected in 1 KiB
steps. The figure includes the probe's thread closure and generator frames
(a few KiB at most).

| Operation | HQC-128 | HQC-192 | HQC-256 |
| --- | ---: | ---: | ---: |
| keygen | 191 KiB | 191 KiB | 206 KiB |
| encaps | 213 KiB | 222 KiB | 233 KiB |
| decaps | 248 KiB | 248 KiB | 248 KiB |

These exceed the initial goals recorded in `docs/planning/HQC.md` (keygen and
decaps at most 96 KiB, encaps at most 64 KiB) by roughly two to four times.
The engine deliberately keeps maximum-size arenas for every parameter set, so
the HQC-256 figure is not much larger than HQC-128. The numbers are reported,
not claimed as acceptable for embedded targets.

## Backends

- `pqcore-hqc-simd` (`crates/simd/pqcore-hqc-simd`) is a safe, `no_std`,
  lane-structured `HqcKernel` implementation without intrinsics. It is
  bit-identical to the portable kernel, checked by differential tests over all
  three parameter sets and edge inputs. No speedup is claimed.
- `pqcore_hw_backend::hqc` is the hardware accelerator boundary:
  `HqcOperation`, `HqcAccelerator`, `HwHqcKernel<A>`, and the bit-identical
  `SoftwareHqcAccelerator`. Only `KernelRepresentation::Plain` is supported;
  `Masked` is reserved and always rejected. No hardware exists and no
  speedup or side-channel resistance is claimed.

## Not implemented

- An expanded-key cache; decapsulation re-derives the key pair every call, as
  the v5.1 seed format requires.
- Any FIPS 207-specific encoding, ACVP corpus (none exists for HQC), or
  certification evidence.
