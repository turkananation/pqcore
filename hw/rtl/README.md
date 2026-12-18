# RTL

No RTL exists in this foundation pass. The kernel specification in
`docs/hw/KERNEL_SPEC.md` defines the interfaces and bounds that RTL must match,
and `hw/golden/` holds the bit-exact vectors it must reproduce.

The hardware ladder (scaffold section 9) requires co-simulation against an
existing open RTL block before any hand-written RTL, then Keccak-f and NTT as
the first owned kernels. Neither step is claimed here.
