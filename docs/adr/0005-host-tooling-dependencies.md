# ADR 0005: Host-only third-party crates for tooling and oracles

## Status

Accepted.

## Context

The boundary forbids third-party crates, but tooling needs a TOML parser and
the differential harness benefits from independent hash implementations.

## Decision

Allow third-party crates only in host-only crates (`xtask`,
`pqcore-vectors`, `verification/fuzz`) with exact pins, a `docs/DEPENDENCIES.md`
entry, and `cargo-deny` policy. No such crate may be linked into the boundary.

## Consequences

- `toml 1.2.3`, `serde_json 1.0.157`, `hex 0.4.3`, `sha2 0.11.3`,
  `sha3 0.12.0`, and `libfuzzer-sys 0.4.13` are permitted in those crates.
- `cargo xtask deps` still enforces the boundary edges.
- Any request to move one of these inward requires an ADR and a
  laboratory-impact note.
