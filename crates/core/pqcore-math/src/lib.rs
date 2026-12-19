//! Bounded modular arithmetic, NTT kernels, and polynomial operations.
//!
//! `no_std`, allocation-free, and free of `unsafe`. Every reduction has a
//! documented bound and every index is checked before use.

#![no_std]
#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::unreachable,
    clippy::todo,
    clippy::unimplemented,
    clippy::indexing_slicing
)]

pub mod mlkem;
pub mod mlkem_kernel;
pub mod modular;
pub mod ntt;
pub mod poly;

#[cfg(kani)]
#[path = "../kani/proofs.rs"]
mod kani_proofs;

pub use mlkem::{
    N as MLKEM_N, POLY_BYTES as MLKEM_POLY_BYTES, Poly as MlKemPoly, Q as MLKEM_Q, barrett_reduce,
    base_mul, base_mul_add, compress, decode_compressed, decode_poly_12_lenient,
    decode_poly_12_strict, decompress, encode_compressed, encode_compressed_unchecked,
    encode_poly_12, field_add, field_mul, field_sub, inv_ntt, ntt as mlkem_ntt, reduce_poly,
    sample_cbd,
};
pub use mlkem_kernel::{MlKemKernel, PortableMlKemKernel};
pub use modular::{Barrett, Montgomery, add_mod, mul_mod, pow_mod, sub_mod};
pub use ntt::{NttKernel, NttParams, intt, ntt};
pub use poly::{add_assign, negate, pointwise_mul, sub_assign};
