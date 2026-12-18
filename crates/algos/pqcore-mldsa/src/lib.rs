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

#[cfg(test)]
extern crate std;

use pqcore_secret::SecretBytes;
use pqcore_types::traits::{Rbg, Signature};
use pqcore_types::{AlgId, Error, ParameterSet, Result};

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

#[cfg(test)]
mod tests {
    use super::{MlDsa65, prehash_supported};
    use pqcore_types::traits::{Rbg, Signature};
    use pqcore_types::{ErrorCode, ParameterSet, Result};

    struct ZeroRbg;

    impl Rbg for ZeroRbg {
        fn fill(&mut self, out: &mut [u8]) -> Result<()> {
            out.fill(0);
            Ok(())
        }
    }

    // REQ: PQC-ALG-002
    #[test]
    fn parameter_metadata_is_asserted() {
        assert_eq!(MlDsa65::ALG_ID.raw(), 5);
        assert_eq!(MlDsa65::NAME, "ML-DSA-65");
        assert_eq!(MlDsa65::SECURITY_CATEGORY, 3);
        assert_eq!(MlDsa65::PUBLIC_KEY_BYTES, 1952);
        assert_eq!(MlDsa65::SECRET_KEY_BYTES, 4032);
        assert_eq!(<MlDsa65 as Signature>::SIGNATURE_BYTES, 3309);
        assert!(!prehash_supported());
    }

    // REQ: PQC-ALG-002
    #[test]
    fn operations_are_explicitly_unsupported() {
        let error = <MlDsa65 as Signature>::keygen(&mut ZeroRbg).map(|_| ());
        assert_eq!(
            error.map_err(|error| error.code()),
            Err(ErrorCode::Unsupported)
        );
    }
}
