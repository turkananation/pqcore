# ADR 0004: Integrity test is a provisional image-digest region

## Status

Proposed (D-P4 remains open).

## Context

A FIPS software integrity test must detect unauthorized modification before
any service. For a Rust binary the accepted mechanism (linker-section markers
versus a whole-image check) has not been agreed with a laboratory.

## Decision for the scaffold

Define `IntegrityRegion` as a streaming interface with an expected SHA-256
digest. The module hashes the stream and compares in constant time before
self-tests. Platform adapters provide the image bytes (`/proc/self/exe` on
Unix, host/mapped memory elsewhere).

This is a provisional mechanism, not a claim that CMVP will accept it.

## Consequences

- The lifecycle and boundary are testable today with an in-memory region.
- The final mechanism can change behind the same trait.
- A laboratory opinion is required in Phase 0 before validation work.
