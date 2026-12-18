# Kernel specification (PQC-HW-001)

A kernel is a fixed-width datapath block that can be implemented in RTL and
verified bit-exactly against the Rust model. Control flow stays outside the
kernel.

## Kernel inventory

| Kernel | Rust model | Input | Output | Bit widths | Bounds | Latency class | Side-channel class |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Keccak-f[1600] | `pqcore_hash::keccak_f1600` | 25 × `u64` state | 25 × `u64` state | 1600 | 24 rounds, fixed | multi-cycle (24 rounds) | state is message-dependent; no secret-dependent branches |
| Sponge absorb/squeeze | `pqcore_hash::KeccakSponge` | rate ≤ 200 bytes | rate ≤ 200 bytes | 8-bit lanes | rate multiple of 8, ≤ 200 | 1 permutation per rate block | same |
| NTT forward | `pqcore_math::ntt` | `N` residues < `q` | `N` residues < `q` | `u32`, `q < 2^31` | `N` power of two, `q` prime, `N | q - 1` | log2(N) butterfly layers | index pattern is public |
| NTT inverse | `pqcore_math::intt` | `N` residues < `q` | `N` residues < `q` | `u32` | same | log2(N) layers + scaling | same |
| Pointwise multiply | `pqcore_math::pointwise_mul` | two coefficient slices | in-place product | `u32` | equal lengths, reduced | combinational | same |
| SHA-256 compression | `pqcore_hash::Sha256` (internal block) | 64-byte block, 8-word state | 8-word state | `u32` | fixed 64 rounds | 64 rounds | message-dependent data, fixed schedule |
| SHA-512 compression | `pqcore_hash::Sha512` (internal block) | 128-byte block, 8-word state | 8-word state | `u64` | fixed 80 rounds | 80 rounds | same |

Planned kernels not yet modelled: WOTS chain step, rejection samplers, hint
operations, and the ML-KEM/ML-DSA compress/decompress functions.

## Interface rules (PQC-HW-002)

Kernels obey the HW-Rust subset:

- No heap, recursion, dynamic dispatch, floating point, or panics.
- Fixed-width integer types in interfaces; no `usize` in kernel signatures.
- Loop bounds are compile-time constants or have a documented maximum.
- Fixed-size arrays with documented access patterns.
- No secret-dependent control flow.
- No `unsafe` and no `std`.

`cargo xtask hw-lint` scans `hw/rtl` and `hw/cosim` for forbidden tokens and
requires this document to exist. Where the check cannot be mechanical, the
review checklist applies.

## Representation seam (PQC-HW-008)

`pqcore_hw_backend::KernelRepresentation` reserves `Masked` for masked or
shared representations. Only `Plain` is implemented; a masked backend returns
`Unsupported` rather than pretending to be masked.

## Golden vectors (PQC-HW-003)

`hw/golden/` holds bit-exact vectors generated from the Rust model by:

```bash
cargo run -p pqcore-vectors --bin generate_golden
```

Each file records the kernel, the input words, and the expected output words
in hexadecimal. RTL co-simulation must consume these files unchanged.

## Co-simulation (PQC-HW-005)

`hw/cosim/` will hold the harness that feeds golden vectors to RTL. No RTL or
co-simulation harness exists yet; the ladder exit criteria in the scaffold
apply.
