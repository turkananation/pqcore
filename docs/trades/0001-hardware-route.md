# Trade study: hardware route (D-P6 input)

| Route | Description | Strength | Weakness | Verdict for the ladder |
| --- | --- | --- | --- | --- |
| A | Hand-written RTL verified against the Rust golden model | Most reliable; standard industry path | Highest effort; needs RTL skills | Primary route |
| B | Rust-subset to Verilog (RustHDL/RHDL) | Leverages Rust kernels | Tool maturity and subset mismatch | Spike after A on Keccak/NTT |
| C | LLVM IR to HLS (rust_hls + Bambu) | Automatic datapath | Experimental; restrictions | One-kernel experiment only |
| D | Formal equivalence RTL vs Rust model | Strong certification evidence | Tool choice open; hard for crypto datapaths | Evaluate later |

Decision is deferred until the Keccak-f and NTT golden vectors are proven
against an existing open RTL block. No route is claimed to work yet.

Golden vectors are generated from the Rust model (`cargo run -p pqcore-vectors
--bin generate_golden`), so whichever route is chosen has one oracle.
