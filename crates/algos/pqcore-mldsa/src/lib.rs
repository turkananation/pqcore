//! ML-DSA (FIPS 204) plugin scaffold.
//!
//! ML-DSA-65 parameter metadata is asserted. Operations, including the
//! pre-hash variant, return [`ErrorCode::Unsupported`] until the implementation
//! phases land; no conformance claim is made and the registry row is `draft`.
//!
//! [`ErrorCode::Unsupported`]: pqcore_types::error::ErrorCode::Unsupported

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

pub mod engine;
pub mod ntt;
pub mod packing;
pub mod params;
pub mod reduce;
pub mod rounding;
pub mod sampling;

use pqcore_secret::SecretBytes;
use pqcore_types::traits::{Rbg, Signature};
use pqcore_types::{AlgId, Error, ParameterSet, Result};

#[cfg(kani)]
#[path = "../kani/proofs.rs"]
mod kani_proofs;

const DETAIL_UNIMPLEMENTED: u32 = 0x0101;

/// ML-DSA-65 parameter set.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MlDsa65;

impl ParameterSet for MlDsa65 {
    // Numeric id from registry/algorithms.toml; xtask cross-checks it.
    const ALG_ID: AlgId = AlgId::from_registry(5);
    const NAME: &'static str = "ML-DSA-65";
    const SECURITY_CATEGORY: u8 = 3;
    const PUBLIC_KEY_BYTES: usize = 1952;
    const SECRET_KEY_BYTES: usize = 4032;
}

/// ML-DSA public verification key.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PublicKey([u8; 1952]);

impl AsRef<[u8]> for PublicKey {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

/// ML-DSA signature.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SignatureBytes([u8; 3309]);

impl AsRef<[u8]> for SignatureBytes {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl Signature for MlDsa65 {
    type Params = Self;
    type PublicKey = PublicKey;
    type SecretKey = SecretBytes<4032>;
    type Signature = SignatureBytes;

    const SIGNATURE_BYTES: usize = 3309;

    fn keygen(_rbg: &mut impl Rbg) -> Result<(Self::PublicKey, Self::SecretKey)> {
        Err(Error::unsupported(DETAIL_UNIMPLEMENTED))
    }

    fn sign(
        _secret_key: &Self::SecretKey,
        _message: &[u8],
        _context: &[u8],
        _rbg: &mut impl Rbg,
    ) -> Result<Self::Signature> {
        Err(Error::unsupported(DETAIL_UNIMPLEMENTED))
    }

    fn verify(
        _public_key: &Self::PublicKey,
        _message: &[u8],
        _context: &[u8],
        _signature: &Self::Signature,
    ) -> Result<()> {
        Err(Error::unsupported(DETAIL_UNIMPLEMENTED))
    }
}

/// Returns whether the FIPS 204 pre-hash service is implemented.
pub const fn prehash_supported() -> bool {
    false
}
