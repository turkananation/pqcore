# ADR 0002: HMAC_DRBG with SHA-256 first

## Status

Accepted (D-P2 closed for v1).

## Context

The module needs an SP 800-90A DRBG from day one. CTR_DRBG with AES would
require an owned AES implementation inside the boundary; HMAC_DRBG reuses the
owned SHA-256 and HMAC.

## Decision

Implement HMAC_DRBG with SHA-256 first. Keep the entropy-source contract
separate so a platform adapter can be assessed independently.

## Consequences

- Fewer boundary primitives in v1.
- SHA-256/HMAC become CAST-covered.
- CTR_DRBG remains a future option if a validated environment requires it.
- The DRBG is not independently validated; PQC-FIPS-009 is structurally met,
  not certified.
