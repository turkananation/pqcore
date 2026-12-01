//! ML-KEM (FIPS 203) — Module-Lattice-Based Key-Encapsulation Mechanism.
//!
//! This crate will provide pure-Rust, constant-time implementations of
//! ML-KEM-512, ML-KEM-768, and ML-KEM-1024.
//!
//! Status: **scaffold only**. Core arithmetic, NTT, sampling, and the
//! actual KEM are not yet implemented.

#![no_std]
#![cfg_attr(docsrs, feature(doc_cfg))]
#![forbid(unsafe_code)]
#![warn(missing_docs, rust_2018_idioms)]

#[cfg(feature = "alloc")]
extern crate alloc;

use pqcore_common::prelude::*;
use pqcore_common::secret::SecretArray;
use zeroize::Zeroize;

/// ML-KEM-768 (NIST security level 3) — the recommended default parameter set.
///
/// This is currently a placeholder type. The real implementation will follow.
#[derive(Clone, Debug)]
pub struct MlKem768;

/// Public encapsulation key for ML-KEM-768.
#[derive(Clone)]
pub struct PublicKey {
    // placeholder — will hold the encoded public key bytes
    pub(crate) bytes: [u8; 1184],
}

impl Drop for PublicKey {
    fn drop(&mut self) {
        self.bytes.zeroize();
    }
}

/// Secret decapsulation key for ML-KEM-768.
pub struct SecretKey {
    // placeholder
    pub(crate) bytes: [u8; 2400],
}

impl Drop for SecretKey {
    fn drop(&mut self) {
        self.bytes.zeroize();
    }
}

/// Ciphertext for ML-KEM-768.
#[derive(Clone)]
pub struct Ciphertext {
    pub(crate) bytes: [u8; 1088],
}

/// Shared secret (32 bytes) produced by ML-KEM.
pub type SharedSecret = SecretArray<32>;

impl MlKem768 {
    /// Generate a key pair (placeholder).
    pub fn keygen(_rng: &mut impl rand_core::CryptoRngCore) -> Result<(PublicKey, SecretKey)> {
        // TODO: real implementation
        Err(Error::Other)
    }

    /// Encapsulate (placeholder).
    pub fn encapsulate(
        _pk: &PublicKey,
        _rng: &mut impl rand_core::CryptoRngCore,
    ) -> Result<(Ciphertext, SharedSecret)> {
        Err(Error::Other)
    }

    /// Decapsulate (placeholder).
    ///
    /// Will be constant-time and use implicit rejection.
    pub fn decapsulate(_sk: &SecretKey, _ct: &Ciphertext) -> SharedSecret {
        SecretArray::zeroed()
    }
}
