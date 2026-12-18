# Variable-time operations (PQC-CT-005)

Every intentionally variable-time operation is listed here with its
justification. Constant-time helpers are in `pqcore-ct`; secret containers are
in `pqcore-secret`.

| Operation | Location | Why it is variable-time | Justification |
| --- | --- | --- | --- |
| `pow_mod` loop | `pqcore-math` | Iterates only over significant exponent bits | Exponent is a public NTT root or public modulus-derived value; never a secret |
| NTT root checks | `pqcore-math` | Branches on length and modulus divisibility | Parameters are public |
| Barrett bound check | `pqcore-math` | Rejects values outside the documented bound | Callers guarantee the bound; the branch is a contract violation path |
| `eq_bytes` length check | `pqcore-ct` | Returns immediately on unequal lengths | Length is public metadata, not secret |
| SHA-2/SHA-3 padding | `pqcore-hash` | Padding length depends on message length | Message length is public; compression rounds are fixed |
| DRBG output loop | `pqcore-drbg` | Iterates over the requested output length | Request length is public |
| FFI length validation | `pqcore-ffi` | Branches on pointer nullness and length | Pointer validity and length are part of the ABI contract |
| CSR encoding | `pqcore-device` | Output length depends on CN/key/signature lengths | All encoded values are public |
| Index reserve | `pqcore-device` | Reads and compares the durable OTP counter | The counter is provisioning state, not a key; anti-reuse is the goal |
| Failover decisions | `pqcore-module` | Branches on fault kind and lifecycle | Operational state is public |

## Constant-time mechanisms

- No secret-dependent branches, indices, or early returns in algorithm logic.
- Masks and selects from `pqcore-ct` (branch-free, wrapping arithmetic,
  optimization barriers). Mask correctness is unit-tested and proved for the
  mask identities where Kani harnesses exist.
- Secret-dependent modular reduction is branchless: Barrett performs two masked
  subtractions; Montgomery performs one masked subtraction.
- Secret types do not implement `Eq`, `Ord`, `Index`, `Copy`, or a
  content-revealing `Debug`.
- The `Masked` kernel representation is reserved but unsupported.

## Limitations

Software constant time is best effort across compilers and targets. No dynamic
timing measurement (dudect-style) or ctgrind memory-tag check has been run in
this environment. Disassembly review of hot paths is a review activity, not an
automated gate. Side-channel resistance in hardware is out of scope.
