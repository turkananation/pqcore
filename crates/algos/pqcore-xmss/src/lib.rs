//! XMSS/XMSS^MT (RFC 8391, SP 800-208) for all approved parameter sets.
//!
//! This crate is inside the PQCore cryptographic boundary. It is `no_std`,
//! allocation-free, panic-free, and `forbid(unsafe_code)`.
//!
//! Verification is the approved-software-service candidate (PQC-STH-002).
//! Key generation and signing are a **non-approved development feature**:
//! SP 800-208 Section 8.1 restricts approved key generation and signature
//! generation to hardware cryptographic modules.
//!
//! The approved catalog is [`XmssSpec::CATALOG`]: twelve XMSS sets and
//! thirty-two XMSS^MT sets over SHA-256, SHA-256/192, SHAKE256/256, and
//! SHAKE256/192. The registered marker [`XmssSha2_256H10`] keeps its registry
//! id and maps to `XMSS-SHA2_10_256` (OID 1).
//!
//! It is implemented for future FIPS 140-3 validation; it is not validated or
//! certified, and the registry rows remain `draft`.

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

pub mod address;
pub mod codec;
pub mod hash;
pub mod kernel;
pub mod ltree;
pub mod params;
pub mod state;
pub mod traversal;
pub mod tree;
mod util;
pub mod wots;
pub mod xmss;
pub mod xmssmt;

#[cfg(kani)]
#[path = "../kani/proofs.rs"]
mod kani_proofs;

use pqcore_types::Result;
use pqcore_types::traits::StatefulSignature;

use crate::params::{XmssHash, XmssSpec};

pub use params::{SpecXmssParams, WotspParams, XmssParams, XmssSha2_256H10, XmssSpecHolder};

/// Fixed-size public key bytes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PublicKeyBytes<const N: usize>([u8; N]);

impl<const N: usize> PublicKeyBytes<N> {
    /// Copies a fixed-length public key.
    ///
    /// # Errors
    ///
    /// Rejects a wrong length.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let array: [u8; N] = bytes
            .try_into()
            .map_err(|_| pqcore_types::Error::invalid_length(0x0100))?;
        Ok(Self(array))
    }

    /// Borrows the encoded key.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl<const N: usize> AsRef<[u8]> for PublicKeyBytes<N> {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

/// Fixed-size signature bytes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SignatureBytes<const N: usize>([u8; N]);

impl<const N: usize> SignatureBytes<N> {
    /// Creates an all-zero signature buffer.
    pub const fn zeroed() -> Self {
        Self([0; N])
    }

    /// Copies a fixed-length signature.
    ///
    /// # Errors
    ///
    /// Rejects a wrong length.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let array: [u8; N] = bytes
            .try_into()
            .map_err(|_| pqcore_types::Error::invalid_length(0x0100))?;
        Ok(Self(array))
    }

    /// Borrows the encoded signature.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl<const N: usize> AsRef<[u8]> for SignatureBytes<N> {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

/// XMSS public key for `XMSS-SHA2_10_256`.
pub type XmssPublicKey = PublicKeyBytes<68>;
/// XMSS signature for `XMSS-SHA2_10_256`.
pub type XmssSignature = SignatureBytes<2500>;

impl StatefulSignature for XmssSha2_256H10 {
    type Params = Self;
    type PublicKey = XmssPublicKey;
    type Signature = XmssSignature;

    fn verify(
        public_key: &Self::PublicKey,
        message: &[u8],
        signature: &Self::Signature,
    ) -> Result<()> {
        xmss::verify(
            &crate::kernel::PortableXmssKernel::new(),
            XmssSpec::new(0x01, XmssHash::Sha2_256, 10, 1),
            public_key.as_bytes(),
            message,
            signature.as_bytes(),
        )
    }
}

/// Verifies an encoded XMSS or XMSS^MT signature.
///
/// # Errors
///
/// Returns an authentication error for an invalid signature and rejects
/// malformed encodings.
pub fn verify(spec: XmssSpec, public_key: &[u8], message: &[u8], signature: &[u8]) -> Result<()> {
    let kernel = crate::kernel::PortableXmssKernel::new();
    if spec.layers == 1 {
        xmss::verify(&kernel, spec, public_key, message, signature)
    } else {
        xmssmt::verify(&kernel, spec, public_key, message, signature)
    }
}
