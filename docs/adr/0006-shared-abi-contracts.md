# ADR 0006: Shared ABI contracts and M1 interface freeze

## Status

Accepted for the M1 interface work. Hardware, certification, and firmware
product decisions remain open.

## Context

`pqcore`, `pqverify`, `pqforge_hal`, and `pqfoundry` each define a C ABI with
its own handle encoding and its own error numbering. The numbers collide
semantically (`-5` is `UNSUPPORTED` in pqcore but `OUT_OF_RANGE` in the other
three; `-7` means three different things). Stateful signatures additionally
need one durable index authority, and firmware needs an entropy callback and a
HAL boundary before any hardware exists.

The owner locked the direction in `docs/planning/INTEGRATION_DECISIONS.md`:
a new shared ABI crate, a new status registry, foundry-owned state for
stateful signatures, and an FFI entropy callback. This ADR records the
concrete encodings chosen for M1.

## Decision

### 1. Shared crate

`pqcore-abi` (`crates/core/pqcore-abi`) is the neutral namespace. It is
`no_std`, allocation-free, dependency-free, and `forbid(unsafe_code)`. It does
not depend on any other layer's crate, so every layer can adopt it without a
dependency cycle.

### 2. Key handle (resolves D3 for M1)

A `KeyHandle` is a `u32`:

```text
bits 31..24  key class   (0 = none, 1..9 defined)
bits 23..16  generation  (0 = invalid)
bits 15..0   slot index
```

Zero is the only "no key" value. Unknown classes and generation zero are
rejected rather than treated as wildcards. Generation rollover retires a slot;
it never wraps. This is a key-material handle, not the 64-bit object handle
used by the existing ABIs.

Tradeoff: 8-bit generations and 16-bit slots bound the key table, but the
value fits the HAL descriptor word and every firmware register, and the
encoding is reviewable. An opaque table index (the alternative in D3) would
have removed the layout guarantee.

### 3. Status registry

Canonical classes are `#[repr(i32)]` with stable **positive** values `0..=16`
(`Ok` through `Internal`). Positive values cannot be mistaken for any native
code, all of which are zero or negative. The four native tables in
`status.rs` are the authority and are covered by table-driven tests.
`pqcore`'s `NOT_INITIALIZED` (`-6`) maps to `InvalidState`; `pqfoundry`'s
`QUORUM_NOT_MET` (`-10`) maps to `Policy`.

Rules: never translate by number, never renumber a native status, `detail` is
diagnostic only, and a mapping function is exhaustive over the source table.

### 4. Version rule

`ABI_VERSION` versions the shared contracts only. Additive functions and
native-status rows do not bump it; layout, bit-field, canonical-value, or
semantic changes do. Compatibility requires exact equality because there is no
minor field to negotiate. Each C header keeps its own integer ABI version.

### 5. Reservation-token protocol

`ReservationAuthority` is the reviewable state machine:
`request -> reserve -> commit | burn`, with `abort` before any durable change.
The durable counter advances before a token is returned and never decreases.
A crash loses RAM-only pending state, so the index stays consumed and the old
token is stale. `restore` rejects snapshots older than the observed floor
(rollback) or from another epoch. Tokens are not `Clone`/`Copy`, and the
authority rejects a second presentation even if a caller keeps one.

`pqfoundry` owns the durable counter. `ReservedSignature` is the pqcore-side
hook for `pqcore-lms`/`pqcore-xmss`; those crates are not modified by this
work.

### 6. Entropy callback

`EntropyCallbackDescriptor` is `#[repr(C)]` with an opaque context pointer and
a nullable `unsafe extern "C"` fill function. Success is exactly `0`; any other
value is a failure whose raw value is diagnostic only and canonicalizes to
`Status::Entropy`. The executable adapter lives in `pqcore-ffi` because the
contract crate forbids unsafe: it zeroizes the output on every failure and
feeds `pqcore-entropy`'s checked adapter, which latches failures.

### 7. Firmware skeleton

`pqfirmware (separate repository)` is a C++17 host simulation of the HAL/accelerator
boundary (descriptor/completion layout, ring, sticky faults, write-only key
vault, request-only zeroize strobe). It targets MISRA C++:2023 but makes **no
compliance claim**: no qualified MISRA checker has been run, and clang-tidy
does not implement MISRA. `docs/misra.md` records the evidence a claim would
need.

### 8. ML-KEM/ML-DSA C exports

All nine ML-KEM operations and all nine ML-DSA operations are exported, plus
`pqcore_module_declare_entropy_source` (key generation refuses without a
sufficient declaration). Buffers use two `#[repr(C)]` descriptors,
`pqcore_buffer_t` and `pqcore_const_buffer_t`, so a call carries at most seven
arguments. Exact lengths are validated before any pointer is dereferenced,
outputs are written only on success, failures zeroize outputs, and secret keys
transit zeroizing `SecretBytes`. The ABI version stays 1 because the change is
additive within ABI 1; the header, symbol lists, layout asserts, C smoke test,
and ABI tests are updated together.

## Consequences

- Every layer now has one shared vocabulary for keys and status classes, and
  one migration table to implement at its boundary.
- The C surface grows from 13 to 32 functions; the packaging export check now
  enforces 32.
- A reservation token is a usable protocol but the real durable counter is
  still in `pqfoundry`; this repository provides the model, not the OTP.
- No hardware, entropy validation, MISRA compliance, or FIPS validation is
  claimed by any part of this ADR.
