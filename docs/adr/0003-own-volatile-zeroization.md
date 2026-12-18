# ADR 0003: Own volatile zeroization instead of a third-party crate

## Status

Accepted (D-P3 closed for v1).

## Context

`pqcore-secret` must zeroize secrets. Using a vetted zeroize crate would place
a third-party crate inside the boundary (F10), requiring laboratory review.

## Decision

Implement volatile zeroization in `pqcore-secret`: a `write_volatile` loop over
the secret bytes followed by a `SeqCst` compiler fence, wrapped in
`SecretBytes` with zeroize-on-drop. This is the only unsafe code in the
core tier, and each volatile write is one documented unsafe operation.

## Consequences

- No third-party crate enters the boundary.
- The unsafe surface is a few lines and inventoried in `REVIEW.md`.
- Compiler guarantees for volatile writes are best effort; hardware copies and
  caches are out of scope.
- If a future review prefers a vetted crate, D-P3 can be reopened with a
  laboratory-impact note.
