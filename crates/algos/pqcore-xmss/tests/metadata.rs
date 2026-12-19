//! XMSS scaffold metadata tests.

use pqcore_types::ParameterSet;
use pqcore_xmss::XmssSha2_256H10;

// REQ: PQC-ALG-004
#[test]
fn metadata_is_registered_without_size_claims() {
    assert_eq!(XmssSha2_256H10::ALG_ID.raw(), 20);
    assert_eq!(XmssSha2_256H10::PUBLIC_KEY_BYTES, 0);
}
