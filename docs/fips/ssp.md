# SSP table (draft)

Security-relevant state in the module boundary. "Transient" means stack-local
and zeroized before return.

| ID | SSP | Location | Size | Protection | Zeroization |
| --- | --- | --- | ---: | --- | --- |
| SSP-1 | DRBG key `K` | `pqcore-drbg::HmacDrbg` | 32 B | `SecretBytes`, no `Debug`/`Eq` | volatile zero on drop, explicit `zeroize()`, on self-test failure |
| SSP-2 | DRBG value `V` | `pqcore-drbg::HmacDrbg` | 32 B | `SecretBytes` | same |
| SSP-3 | Reseed counter | `pqcore-drbg::HmacDrbg` | 4 B | public-state counter | reset on zeroize |
| SSP-4 | Entropy seed material | `pqcore-module`, FFI seed buffer | ≤ 128 B | stack local | `zeroize_volatile` after DRBG call |
| SSP-5 | HMAC inner/outer pads | `pqcore-hash::hmac` | 64/128 B | stack local | **not explicitly zeroized** (residual risk; see below) |
| SSP-6 | PUF device secret | `pqcore-device::puf` | 32 B | `Zeroizing` | zero on drop |
| SSP-7 | PUF helper data | `pqcore-device::puf` | 64 B | not secret by design | zeroized on drop |
| SSP-8 | OTP signing index | `pqcore-device::otp` | durable | one-way bits, rollback-protected | never cleared; monotonic |

## Zeroization coverage

- Explicit service: `pqcore_module_zeroize` (C ABI) / `Zeroizing` on module
  zeroize.
- On error: a self-test or integrity failure calls `Module::fail`, which
  zeroizes the DRBG before latching the error.
- On drop: `SecretBytes::drop` uses volatile writes plus a compiler fence.

## Known gaps

- HMAC pad buffers are stack-local but not explicitly zeroized. Closing this
  requires the hash layer to own a scrub routine or the secret layer to
  provide one; it is recorded as a residual risk.
- Zeroization cannot clear hardware copies, caches, or the key vault. The
  hardware zeroize strobe is the platform's responsibility.
- Compiler-level guarantees for volatile writes are best effort.

This table is checked by review; `docs/fips/self-tests.md` covers the error
path that triggers zeroization.
