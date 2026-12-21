# Entropy architecture: QRNG, TRNG, and mobile OS CSPRNG

Status: **design and local mock evidence, not an entropy validation.** Nothing
in this document is a NIST SP 800-90B validation, a FIPS 140-3 entropy
assessment, a QRNG silicon claim, or an Android/iOS device claim. Each
platform entropy source is a distinct operational environment and needs its
own laboratory assessment before it can support an approved-mode claim.

## Layers

```text
physical source (QRNG chip, TRNG, OS CSPRNG, board RNG)
        |
        v
transport / driver adapter          (pqcore-entropy::qrng, mobile, platform-*)
        |
        v
raw byte stream
        |
        v
continuous health tests             (repetition count + adaptive proportion)
startup check                       (sample count + symbol diversity)
        |
        v
SHAKE256 conditioning               (domain tag, personalization, length framing)
        |
        v
pqcore_types::Entropy  -->  pqcore-module  -->  HMAC_DRBG-SHA256
```

`pqcore-entropy` is `no_std`, allocation-free, and `forbid(unsafe_code)`. It
implements `pqcore_types::Entropy`, so a conditioned source can seed the
module DRBG through `Module::instantiate_drbg`. The module latches `Error` on
entropy failure; the checked adapter latches its own failure as well.

## Source classes

| Class | Adapter | What is asserted locally | What is not asserted |
| --- | --- | --- | --- |
| ID Quantique QRNG | `IdQuantiqueQrng<T: QrngTransport>` | Chunked reads, status before and after every chunk, startup gating, fail-latched errors, mock-transport fault matrix | Register map, bus timing, measurement-head behavior, or silicon health |
| Generic TRNG | Any `RawEntropySource` (blanket over `Entropy`) | Health tests, conditioning, startup diversity, fail-closed behavior | Min-entropy estimate or physical source quality |
| Android | `AndroidCsprng<F>` callback | Callback plumbing and error propagation | JNI integration or device behavior |
| iOS | `IosCsprng<F>` callback | Callback plumbing and error propagation | Swift/C integration or device behavior |
| Mixed hardware + OS | `MixedEntropy<O, H>` | Both sources required; SHAKE256 mixing with chunk domain separation | That the hardware source is healthy by itself (wrap it in `CheckedEntropy`) |
| Board/host entropy | `pqcore-platform-baremetal`, `pqcore-platform-wasm`, `pqcore-platform-std` | Callback or OS source plumbing | Board RNG or OS entropy quality |

## Platform coverage

"All platforms" is handled by a callback-first design, not by one crate per
OS: any environment can supply entropy through the generic adapters. Named
adapters and actual test evidence are narrower.

| Environment | Path | Evidence | Gap |
| --- | --- | --- | --- |
| Linux/macOS/BSD/Solaris/AIX (Unix-like host) | `pqcore-platform-std::OsEntropy` (`/dev/urandom`) | Host tests on x86_64 Linux | Only Linux executed; std is outside the boundary |
| Windows | `pqcore-platform-std::OsEntropy` (`BCryptGenRandom` through `WindowsCsprng`) | Mock callback test; x86_64-pc-windows-msvc compile check | No Windows execution in this session; the Windows CI runner executes the adapter test |
| WASI / wasm32 | `pqcore-platform-wasm::HostEntropy` host callback | wasm32 build | No wasm execution test |
| Bare metal (Cortex-M, RISC-V, MSP430, ...) | `pqcore-platform-baremetal::BoardEntropy` board callback | riscv32imac build | No hardware RNG test |
| Android | `AndroidCsprng<F>` callback (`getrandom` or `SecureRandom`) | Mock callback test | No JNI layer or device test |
| iOS/iPadOS/watchOS/tvOS/visionOS | `IosCsprng<F>` callback (`SecRandomCopyBytes`) | Mock callback test | No Swift/C layer or device test |
| RTOS (FreeRTOS, Zephyr, NuttX, ...) | generic callback through `pqcore-platform-baremetal` or `RawEntropySource` | Same callback tests | No named adapter |
| Secure element / TEE / TrustZone | `MixedEntropy` + `CheckedEntropy` over a vendor callback | Mock hardware tests | No vendor driver |
| QRNG (ID Quantique) | `IdQuantiqueQrng<T: QrngTransport>` | Mock transport tests | No silicon or vendor driver |
| Generic TRNG | `RawEntropySource` blanket implementation | Health/conditioning tests | No physical source |
| aarch64 host | portable Rust | Not executed | CI currently builds x86_64, riscv32imac, wasm32, thumbv7em, s390x only; PQC-PORT-002 asks for aarch64 |

Every row without a physical device is plumbing evidence only. No platform
entropy source has been assessed by a laboratory.

## Startup and continuous health tests

`pqcore-entropy::health` implements the *shapes* of the SP 800-90B continuous
tests with explicit parameters:

- **Repetition count test**: fails when consecutive identical samples reach
  `repetition_cutoff`.
- **Adaptive proportion test**: fails when the first sample of a sliding
  window repeats `adaptive_cutoff` times within `adaptive_window`.
- **Startup check**: consumes `startup_samples` raw bytes through both
  continuous tests and requires at least `startup_distinct_min` distinct byte
  values before any conditioned output is released.

`HealthTestConfig::full_entropy_8bit()` supplies conservative defaults for a
nominal 8-bit full-entropy source. Production deployments must derive cutoffs
and window sizes from the source's assessed min-entropy and document that
derivation. The defaults are not a substitute for an entropy assessment.

Any health failure latches the adapter. Every later call, including
`start()`, returns an entropy failure without touching the source again.

## Conditioning

`condition_entropy(raw, personalization, out)` applies SHAKE256 with:

1. a fixed domain tag (`PQCore-Entropy-Conditioner-v1`);
2. the personalization length and bytes;
3. the raw input length as a 64-bit big-endian value;
4. the raw bytes;
5. output squeezed to the requested length.

Length framing prevents ambiguous concatenations, and personalization keeps
outputs from different operational environments distinct. Conditioning is a
post-processing step; it does not create entropy. A stuck or predictable
source must still be rejected by the health tests.

## ID Quantique QRNG contract

`QrngTransport` is the vendor boundary:

```rust
pub trait QrngTransport {
    fn status(&mut self) -> Result<QrngStatus>;
    fn read_raw(&mut out: &mut [u8]) -> Result<usize>;
}
```

A board or OS driver implements it by mapping vendor status registers and
read commands. Requirements on implementations:

- never block indefinitely;
- report device faults as typed errors, not zero-filled success;
- return a partial count only when the device made progress;
- keep register maps and timing in the driver crate, not in the boundary.

`IdQuantiqueQrng` enforces:

- `startup()` checks device health once and must succeed before any read;
- reads are split into chunks of at most 64 bytes;
- status is checked before and after every chunk;
- zero-length reads, oversize counts, and transport errors latch a failure;
- a latched adapter never reads the device again.

The mock-transport tests cover healthy chunked reads, status failure before
and after a read, zero reads, oversize reads, transport errors, startup
failure, and conditioning of QRNG output. No ID Quantique hardware was
available in this environment.

## Mobile guidance

Android and iOS integrations live outside this workspace. The callbacks must:

- call the OS CSPRNG (`getrandom`/`getrandom(2)` or
  `java.security.SecureRandom.nextBytes` on Android;
  `SecRandomCopyBytes(kSecRandomDefault, ...)` on iOS);
- return an error unless the OS call succeeds;
- never fall back to time, process IDs, or a weaker generator.

The OS CSPRNG is the entropy source of record on those platforms. Optional
hardware entropy (for example a secure element or a sensor RNG) should be
wrapped in `CheckedEntropy` before `MixedEntropy` so that a failed hardware
source latches instead of silently contributing nothing.

## DRBG seeding through the module boundary

`crates/platform/pqcore-entropy/tests/module_boundary.rs` proves the path:

1. construct `CheckedEntropy` over a raw source;
2. run the module integrity check and CASTs;
3. call `Module::instantiate_drbg(&mut entropy)`;
4. finalize to `Operational` and draw two distinct output blocks.

A second test proves that an entropy startup failure puts the module in its
terminal `Error` state and that a later retry cannot recover it.

## Evidence map

| Claim | Evidence |
| --- | --- |
| Repetition/adaptive/startup behavior | `crates/platform/pqcore-entropy/tests/health.rs` |
| Conditioning is domain-separated and length-framed | `crates/platform/pqcore-entropy/tests/health.rs` |
| Stuck/alternating/short/failing sources latch | `crates/platform/pqcore-entropy/tests/checked.rs` |
| QRNG chunking, status checks, fault latching | `crates/platform/pqcore-entropy/tests/qrng.rs` |
| Android/iOS callback and mixed-source behavior | `crates/platform/pqcore-entropy/tests/mobile.rs` |
| Windows CSPRNG callback plumbing | `crates/platform/pqcore-entropy/tests/windows.rs` |
| Module DRBG seeding and terminal error | `crates/platform/pqcore-entropy/tests/module_boundary.rs` |

## Remaining gaps

- No physical entropy source, QRNG device, phone, or laboratory measurement
  was available; all tests use deterministic mock sources.
- Min-entropy estimation, restart testing, and SP 800-90B validation are
  external work.
- Platform-specific drivers (Linux spidev, vendor SDK, JNI, Swift) are not
  committed here.
- The conditioning claim assumes the raw source passed health tests; it is
  not a substitute for an assessed source.
