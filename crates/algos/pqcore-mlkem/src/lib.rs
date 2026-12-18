//! ML-KEM (FIPS 203) plugin scaffold.
//!
//! ML-KEM-768 parameter metadata is asserted. Operations return
//! [`ErrorCode::Unsupported`] until the implementation phases land; this crate
//! makes no conformance claim and its registry row is `draft`.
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
use pqcore_types::traits::{Kem, Rbg};
use pqcore_types::{AlgId, Error, ParameterSet, Result};

const DETAIL_UNIMPLEMENTED: u32 = 0x0101;

/// ML-KEM-768 parameter set.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MlKem768;

impl ParameterSet for MlKem768 {
    // Numeric id from registry/algorithms.toml; xtask cross-checks it.
    const ALG_ID: AlgId = AlgId::from_registry(2);
    const NAME: &'static str = "ML-KEM-768";
    const SECURITY_CATEGORY: u8 = 3;
    const PUBLIC_KEY_BYTES: usize = 1184;
    const SECRET_KEY_BYTES: usize = 2400;
}

/// ML-KEM encapsulation key.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EncapsulationKey([u8; 1184]);

impl AsRef<[u8]> for EncapsulationKey {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

/// ML-KEM ciphertext.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Ciphertext([u8; 1088]);

impl AsRef<[u8]> for Ciphertext {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl Kem for MlKem768 {
    type Params = Self;
    type EncapsulationKey = EncapsulationKey;
    type DecapsulationKey = SecretBytes<2400>;
    type Ciphertext = Ciphertext;
    type SharedSecret = SecretBytes<32>;

    const CIPHERTEXT_BYTES: usize = 1088;
    const SHARED_SECRET_BYTES: usize = 32;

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

#[cfg(test)]
mod tests {
    use super::MlKem768;
    use pqcore_types::traits::{Kem, Rbg};
    use pqcore_types::{ErrorCode, ParameterSet, Result};

    struct ZeroRbg;

    impl Rbg for ZeroRbg {
        fn fill(&mut self, out: &mut [u8]) -> Result<()> {
            out.fill(0);
            Ok(())
        }
    }

    // REQ: PQC-ALG-001
    #[test]
    fn parameter_metadata_is_asserted() {
        assert_eq!(MlKem768::ALG_ID.raw(), 2);
        assert_eq!(MlKem768::NAME, "ML-KEM-768");
        assert_eq!(MlKem768::SECURITY_CATEGORY, 3);
        assert_eq!(MlKem768::PUBLIC_KEY_BYTES, 1184);
        assert_eq!(MlKem768::SECRET_KEY_BYTES, 2400);
        assert_eq!(<MlKem768 as Kem>::CIPHERTEXT_BYTES, 1088);
        assert_eq!(<MlKem768 as Kem>::SHARED_SECRET_BYTES, 32);
    }

    // REQ: PQC-ALG-001
    #[test]
    fn operations_are_explicitly_unsupported() {
        let error = <MlKem768 as Kem>::keygen(&mut ZeroRbg).map(|_| ());
        assert_eq!(
            error.map_err(|error| error.code()),
            Err(ErrorCode::Unsupported)
        );
    }
}
