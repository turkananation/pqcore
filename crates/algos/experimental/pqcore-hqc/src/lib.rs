//! HQC (planned FIPS 207) experimental plugin.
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

use pqcore_types::traits::{Kem, Rbg};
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

/// HQC-128 parameter set.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Hqc128;

impl ParameterSet for Hqc128 {
    // Numeric id from registry/algorithms.toml; xtask cross-checks it.
    const ALG_ID: AlgId = AlgId::from_registry(23);
    const NAME: &'static str = "HQC-128";
    const SECURITY_CATEGORY: u8 = 0;
    const PUBLIC_KEY_BYTES: usize = 0;
    const SECRET_KEY_BYTES: usize = 0;
}

impl Kem for Hqc128 {
    type Params = Self;
    type EncapsulationKey = UnassertedBytes;
    type DecapsulationKey = ();
    type Ciphertext = UnassertedBytes;
    type SharedSecret = ();

    const CIPHERTEXT_BYTES: usize = 0;
    const SHARED_SECRET_BYTES: usize = 0;

    fn keygen(_rbg: &mut impl Rbg) -> Result<(Self::EncapsulationKey, Self::DecapsulationKey)> {
        Err(Error::unsupported(DETAIL_UNIMPLEMENTED))
    }

    fn encaps(
        _ek: &Self::EncapsulationKey,
        _rbg: &mut impl Rbg,
    ) -> Result<(Self::Ciphertext, Self::SharedSecret)> {
        Err(Error::unsupported(DETAIL_UNIMPLEMENTED))
    }

    fn decaps(
        _dk: &Self::DecapsulationKey,
        _ciphertext: &Self::Ciphertext,
    ) -> Result<Self::SharedSecret> {
        Err(Error::unsupported(DETAIL_UNIMPLEMENTED))
    }
}
