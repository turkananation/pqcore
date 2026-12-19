//! LMS scaffold metadata tests.

use pqcore_lms::LmsSha256M32H10;
use pqcore_types::ParameterSet;

// REQ: PQC-ALG-004
#[test]
fn metadata_is_registered_without_size_claims() {
    assert_eq!(LmsSha256M32H10::ALG_ID.raw(), 19);
    assert_eq!(LmsSha256M32H10::PUBLIC_KEY_BYTES, 0);
    assert_eq!(LmsSha256M32H10::SECRET_KEY_BYTES, 0);
}
