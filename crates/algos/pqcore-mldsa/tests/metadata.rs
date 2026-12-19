//! ML-DSA-65 scaffold metadata and unsupported-operation tests.

use pqcore_mldsa::{MlDsa65, prehash_supported};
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
