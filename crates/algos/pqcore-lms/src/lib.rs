//! LMS/HSS (RFC 8554, RFC 9858, SP 800-208) for all approved parameter sets.
//!
//! This crate is inside the PQCore cryptographic boundary. It is `no_std`,
//! allocation-free, panic-free, and `forbid(unsafe_code)`.
//!
//! Verification is the approved-software-service candidate (PQC-STH-002).
//! Key generation and signing are a **non-approved development feature**:
//! SP 800-208 Section 8.1 restricts approved key generation and signature
//! generation to hardware cryptographic modules. The stateful signer in
//! `state` exists for testing and for a future hardware-backed service; it
//! reports no approval and is only compiled with the non-default `signing`
//! Cargo feature.
//!
//! Implemented coverage: all 16 LM-OTS sets, all 20 LMS tree sets, and HSS
//! with `L = 1..=8` (RFC 8554 Section 6), using the four SP 800-208 hash
//! functions. The registered marker [`LmsSha256M32H10`] keeps its registry id
//! and its representative pairing is documented by
//! [`REPRESENTATIVE_OTS_TYPECODE`].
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

pub mod codec;
pub mod hash;
pub mod hss;
pub mod kernel;
pub mod lmots;
pub mod lms;
pub mod params;
#[cfg(feature = "signing")]
pub mod state;
pub mod traversal;
mod util;

#[cfg(kani)]
#[path = "../kani/proofs.rs"]
mod kani_proofs;

use pqcore_types::Result;
use pqcore_types::traits::StatefulSignature;

use crate::kernel::PortableLmsKernel;
use crate::params::{LmOtsParams, LmsHash, LmsSpec};

pub use params::{
    LmOtsParams as LmOtsParamSet, LmOtsSet, LmsParams, LmsSha256M32H10, LmsTreeParams, LmsTreeSet,
    SpecLmsParams,
};

/// LM-OTS typecode used by the registered marker's representative pairing.
///
/// The registry row `LMS-SHA256-M32-H10` names only the LMS tree, so a concrete
/// LM-OTS set has to be chosen for the `StatefulSignature` implementation.
/// This crate uses `LMOTS_SHA256_N32_W8` (typecode 4) and documents the choice
/// instead of hiding it. Expanding the registry row is a separate decision.
pub const REPRESENTATIVE_OTS_TYPECODE: u32 = 0x04;

/// Full specification of the registered marker's representative pairing.
pub const REGISTERED_LMS_SPEC: LmsSpec = LmsSpec {
    ots: LmOtsParams::new(LmsHash::Sha256, 8),
    ots_typecode: REPRESENTATIVE_OTS_TYPECODE,
    lms_typecode: 0x06,
    height: 10,
};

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

    /// Borrows the encoded signature mutably.
    pub fn as_mut_bytes(&mut self) -> &mut [u8] {
        &mut self.0
    }
}

impl<const N: usize> AsRef<[u8]> for SignatureBytes<N> {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

/// LMS public key for the registered representative pairing.
pub type LmsPublicKey = PublicKeyBytes<56>;
/// LMS signature for the registered representative pairing (`h = 10`, `w = 8`).
pub type LmsSignature = SignatureBytes<1452>;

impl StatefulSignature for LmsSha256M32H10 {
    type Params = Self;
    type PublicKey = LmsPublicKey;
    type Signature = LmsSignature;

    fn verify(
        public_key: &Self::PublicKey,
        message: &[u8],
        signature: &Self::Signature,
    ) -> Result<()> {
        lms::verify(
            &PortableLmsKernel::new(),
            public_key.as_bytes(),
            message,
            signature.as_bytes(),
        )
    }
}

/// Verifies any encoded LMS public key/signature pair.
///
/// # Errors
///
/// Returns an authentication error for an invalid signature and rejects
/// malformed encodings.
pub fn verify(public_key: &[u8], message: &[u8], signature: &[u8]) -> Result<()> {
    lms::verify(&PortableLmsKernel::new(), public_key, message, signature)
}

/// Verifies any encoded HSS public key/signature pair.
///
/// # Errors
///
/// Returns an authentication error for an invalid signature and rejects
/// malformed encodings.
pub fn hss_verify(public_key: &[u8], message: &[u8], signature: &[u8]) -> Result<()> {
    hss::verify(&PortableLmsKernel::new(), public_key, message, signature)
}
