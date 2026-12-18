//! LMS/HSS (SP 800-208, RFC 8554) plugin scaffold.
//!
//! Only verification is exposed; key generation and signing are
//! hardware-restricted (PQC-ALG-005, PQC-STH-002) and intentionally absent from
//! this software trait. Sizes are unasserted and verification returns
//! [`ErrorCode::Unsupported`] until implemented.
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

use pqcore_types::traits::StatefulSignature;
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

/// LMS_SHA256_M32_H10 parameter set.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LmsSha256M32H10;

impl ParameterSet for LmsSha256M32H10 {
    // Numeric id from registry/algorithms.toml; xtask cross-checks it.
    const ALG_ID: AlgId = AlgId::from_registry(19);
    const NAME: &'static str = "LMS-SHA256-M32-H10";
    const SECURITY_CATEGORY: u8 = 0;
    const PUBLIC_KEY_BYTES: usize = 0;
    const SECRET_KEY_BYTES: usize = 0;
}

impl StatefulSignature for LmsSha256M32H10 {
    type Params = Self;
    type PublicKey = UnassertedBytes;
    type Signature = UnassertedBytes;

    fn verify(
        _public_key: &Self::PublicKey,
        _message: &[u8],
        _signature: &Self::Signature,
    ) -> Result<()> {
        Err(Error::unsupported(DETAIL_UNIMPLEMENTED))
    }
}

#[cfg(test)]
mod tests {
    use super::LmsSha256M32H10;
    use pqcore_types::ParameterSet;

    // REQ: PQC-ALG-004
    #[test]
    fn metadata_is_registered_without_size_claims() {
        assert_eq!(LmsSha256M32H10::ALG_ID.raw(), 19);
        assert_eq!(LmsSha256M32H10::PUBLIC_KEY_BYTES, 0);
        assert_eq!(LmsSha256M32H10::SECRET_KEY_BYTES, 0);
    }
}
