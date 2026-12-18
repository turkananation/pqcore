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

#[cfg(test)]
extern crate std;

pub mod modular;
pub mod ntt;
pub mod poly;

#[cfg(test)]
mod tests;

#[cfg(kani)]
#[path = "../kani/proofs.rs"]
mod kani_proofs;

pub use modular::{Barrett, Montgomery, add_mod, mul_mod, pow_mod, sub_mod};
pub use ntt::{NttKernel, NttParams, intt, ntt};
pub use poly::{add_assign, negate, pointwise_mul, sub_assign};
