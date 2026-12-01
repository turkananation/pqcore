//! SLH-DSA (FIPS 205) — Stateless Hash-Based Digital Signature Algorithm.
//!
//! Scaffold only.

#![no_std]
#![cfg_attr(docsrs, feature(doc_cfg))]
#![forbid(unsafe_code)]
#![warn(missing_docs, rust_2018_idioms)]

#[cfg(feature = "alloc")]
extern crate alloc;

use pqcore_common::prelude::*;
use zeroize::Zeroize;

/// Placeholder for a concrete SLH-DSA parameter set (e.g. SLH-DSA-SHA2-128s).
#[derive(Clone, Debug)]
pub struct SlhDsa;

/// Public verification key.
#[derive(Clone)]
pub struct PublicKey {
    pub(crate) bytes: [u8; 32], // sizes vary widely by parameter set
}

impl Drop for PublicKey {
    fn drop(&mut self) {
        self.bytes.zeroize();
    }
}

/// Secret signing key.
pub struct SecretKey {
    pub(crate) bytes: [u8; 64],
}

impl Drop for SecretKey {
    fn drop(&mut self) {
        self.bytes.zeroize();
    }
}

/// Signature.
#[derive(Clone)]
pub struct Signature {
    pub(crate) bytes: [u8; 7856], // example size; real sizes differ
}

impl SlhDsa {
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
