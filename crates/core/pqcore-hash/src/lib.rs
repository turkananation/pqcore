//! Owned hash functions for PQCore: SHA-2, SHA-3, SHAKE, and HMAC.
//!
//! `no_std`, allocation-free, and free of `unsafe`. Every function is
//! implemented in this workspace; no third-party crate sits inside the
//! cryptographic boundary.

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

pub mod hmac;
pub mod keccak;
pub mod sha2;

#[cfg(test)]
mod tests;

#[cfg(kani)]
#[path = "../kani/proofs.rs"]
mod kani_proofs;

pub use hmac::{hmac_sha256, hmac_sha512, verify_hmac_sha256, verify_hmac_sha512};
pub use keccak::{KeccakSponge, Sha3_256, Sha3_512, Shake128, Shake256, keccak_f1600};
pub use sha2::{Sha256, Sha512};
