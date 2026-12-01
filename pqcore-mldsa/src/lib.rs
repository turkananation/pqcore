//! ML-DSA (FIPS 204) — Module-Lattice-Based Digital Signature Algorithm.
//!
//! Scaffold only. Full constant-time implementation pending.

#![no_std]
#![cfg_attr(docsrs, feature(doc_cfg))]
#![forbid(unsafe_code)]
#![warn(missing_docs, rust_2018_idioms)]

#[cfg(feature = "alloc")]
extern crate alloc;

use pqcore_common::prelude::*;
use zeroize::Zeroize;

/// ML-DSA-65 (NIST level 3) — recommended default.
#[derive(Clone, Debug)]
pub struct MlDsa65;

/// Public verification key (placeholder sizes).
#[derive(Clone)]
pub struct PublicKey {
    pub(crate) bytes: [u8; 1952],
}

impl Drop for PublicKey {
    fn drop(&mut self) {
        self.bytes.zeroize();
    }
}

/// Secret signing key.
pub struct SecretKey {
    pub(crate) bytes: [u8; 4032],
}

impl Drop for SecretKey {
    fn drop(&mut self) {
        self.bytes.zeroize();
    }
}

/// Signature.
#[derive(Clone)]
pub struct Signature {
    pub(crate) bytes: [u8; 3309],
}

impl MlDsa65 {
    /// Generate a key pair (placeholder).
    pub fn keygen(_rng: &mut impl rand_core::CryptoRngCore) -> Result<(PublicKey, SecretKey)> {
        Err(Error::Other)
    }

    /// Sign a message (placeholder).
    pub fn sign(
        _sk: &SecretKey,
        _msg: &[u8],
        _rng: &mut impl rand_core::CryptoRngCore,
    ) -> Result<Signature> {
        Err(Error::Other)
    }

    /// Verify a signature (placeholder).
    pub fn verify(_pk: &PublicKey, _msg: &[u8], _sig: &Signature) -> bool {
        false
    }
}
