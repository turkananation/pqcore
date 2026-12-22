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

pub mod bits;
pub mod hmac;
pub mod keccak;
pub mod keccak_kernel;
pub mod multibuffer;
pub mod sha2;
pub mod sp800_185;

#[cfg(kani)]
#[path = "../kani/proofs.rs"]
mod kani_proofs;

pub use bits::BitSponge;
pub use hmac::{hmac_sha256, hmac_sha512, verify_hmac_sha256, verify_hmac_sha512};
pub use keccak::{
    KeccakSponge, SHA3_224_RATE, SHA3_256_RATE, SHA3_384_RATE, SHA3_512_RATE, SHAKE128_RATE,
    SHAKE256_RATE, Sha3_224, Sha3_256, Sha3_384, Sha3_512, Shake128, Shake256, ShakeReader,
    keccak_f1600, named_rate,
};
pub use keccak_kernel::{KeccakKernel, PortableKeccakKernel};
pub use sha2::{Sha224, Sha256, Sha384, Sha512, Sha512Trunc224, Sha512Trunc256};
pub use sp800_185::{CShake, Kmac, ParallelHash, TupleHash};
