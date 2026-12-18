//! FN-DSA (FIPS 206 draft) experimental plugin.
//!
//! Outside the cryptographic boundary. The standard is not final, so this
//! crate is `non-approved` and returns [`ErrorCode::Unsupported`].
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

use pqcore_types::traits::{Rbg, Signature};
use pqcore_types::{AlgId, Error, ParameterSet, Result};

const DETAIL_UNIMPLEMENTED: u32 = 0x0101;

/// Zero-length encoded value used while sizes are unasserted.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct UnassertedBytes;

impl AsRef<[u8]> for UnassertedBytes {
    fn as_ref(&self) -> &[u8] {
        &[]
    }
}

/// FN-DSA-512 parameter set.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FnDsa512;

impl ParameterSet for FnDsa512 {
    // Numeric id from registry/algorithms.toml; xtask cross-checks it.
    const ALG_ID: AlgId = AlgId::from_registry(21);
    const NAME: &'static str = "FN-DSA-512";
    const SECURITY_CATEGORY: u8 = 0;
    const PUBLIC_KEY_BYTES: usize = 0;
    const SECRET_KEY_BYTES: usize = 0;
}

impl Signature for FnDsa512 {
    type Params = Self;
    type PublicKey = UnassertedBytes;
    type SecretKey = ();
    type Signature = UnassertedBytes;

    const SIGNATURE_BYTES: usize = 0;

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
