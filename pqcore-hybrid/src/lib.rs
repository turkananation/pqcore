//! Hybrid post-quantum + classical key encapsulation mechanisms.
//!
//! Intended constructions:
//! - X25519MLKEM768 (draft-ietf-tls-ecdhe-mlkem style)
//! - SecP256r1MLKEM768
//! - SecP384r1MLKEM1024
//!
//! Scaffold only — classical components and combiner not yet implemented.

#![no_std]
#![cfg_attr(docsrs, feature(doc_cfg))]
#![forbid(unsafe_code)]
#![warn(missing_docs, rust_2018_idioms)]

#[cfg(feature = "alloc")]
extern crate alloc;

use pqcore_common::prelude::*;

/// Placeholder for the X25519 + ML-KEM-768 hybrid KEM.
#[derive(Clone, Debug)]
pub struct X25519MlKem768;

impl X25519MlKem768 {
    /// Generate a hybrid key pair (placeholder).
    pub fn keygen(_rng: &mut impl rand_core::CryptoRngCore) -> Result<((), ())> {
        Err(Error::Other)
    }
}
