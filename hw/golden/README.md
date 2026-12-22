# Hardware golden vectors

Bit-exact vectors generated from the Rust model (PQC-HW-003):

```bash
cargo run -p pqcore-vectors --bin generate_golden
```

| File | Kernel |
| --- | --- |
| `keccak_f1600.txt` | 25-lane Keccak-f[1600] permutation |
| `ntt_toy.txt` | Forward/inverse NTT, `N = 8`, `q = 17`, primitive root 9 |

Format: comment lines beginning with `#`, one `key: word word ...` record per
line, words in hexadecimal. RTL co-simulation consumes these files unchanged.

No RTL kernel consumes them yet: `hw/rtl/pqforge_csr.sv` is a register stub,
not a Keccak or NTT datapath.
