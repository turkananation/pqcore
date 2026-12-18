//! SLH-DSA (FIPS 205) plugin scaffold.
//!
//! This foundation pass defines one parameter-set marker and the kind-trait
//! contract. Encoded sizes are deliberately not asserted (zero), and
//! operations return [`ErrorCode::Unsupported`]; the registry holds all twelve
//! FIPS 205 parameter sets as `draft`.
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

/// SLH-DSA-SHA2-128s parameter set.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SlhDsaSha2_128s;

impl ParameterSet for SlhDsaSha2_128s {
    // Numeric id from registry/algorithms.toml; xtask cross-checks it.
    const ALG_ID: AlgId = AlgId::from_registry(7);
    const NAME: &'static str = "SLH-DSA-SHA2-128s";
    const SECURITY_CATEGORY: u8 = 1;
    const PUBLIC_KEY_BYTES: usize = 0;
    const SECRET_KEY_BYTES: usize = 0;
}

impl Signature for SlhDsaSha2_128s {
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

#[cfg(test)]
mod tests {
    use super::SlhDsaSha2_128s;
    use pqcore_types::{ErrorCode, ParameterSet};

    // REQ: PQC-ALG-003
    #[test]
    fn metadata_is_registered_but_sizes_are_unasserted() {
        assert_eq!(SlhDsaSha2_128s::ALG_ID.raw(), 7);
        assert_eq!(SlhDsaSha2_128s::SECURITY_CATEGORY, 1);
        assert_eq!(SlhDsaSha2_128s::PUBLIC_KEY_BYTES, 0);
        assert_eq!(SlhDsaSha2_128s::SECRET_KEY_BYTES, 0);
        assert_eq!(ErrorCode::Unsupported.status(), -5);
    }
}
