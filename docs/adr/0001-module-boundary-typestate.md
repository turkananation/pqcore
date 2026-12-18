# ADR 0001: One module boundary with a typestate service view

## Status

Accepted.

## Context

FIPS 140-3 applies to a cryptographic module in an approved mode. Scattering
services across crates makes the boundary impossible to describe, and letting
any caller hash or draw randomness before self-tests makes the lifecycle
decorative.

## Decision

- `pqcore-module` is the cryptographic boundary. Only it exposes services.
- The lifecycle is a runtime state machine (`Uninitialized`, `SelfTesting`,
  `Operational`, `Error`).
- Services live on `Operational<'_>`, a typestate view that can only be
  obtained from an operational module. `Module` itself exposes no
  cryptographic service.
- `Error` is terminal in ABI 1.
- Internal crates are not re-exported from the module.

## Consequences

FFI and platform layers interact through the module only. A caller cannot
skip the state machine without bypassing the type system. Algorithms must be
wired through the module to be usable, which keeps the boundary small.
