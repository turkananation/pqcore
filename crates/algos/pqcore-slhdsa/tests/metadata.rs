//! SLH-DSA scaffold metadata tests.

use pqcore_slhdsa::SlhDsaSha2_128s;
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
