#![no_main]

// REQ: PQC-ALG-004

use libfuzzer_sys::fuzz_target;

const KEY: [u8; 32] = [0x5A; 32];

fuzz_target!(|data: &[u8]| {
    if data.len() > 1024 {
        return;
    }
    // Arbitrary bytes must be rejected without panicking.
    let _ = pqcore_lms::state::StateRecord::decode(data, &KEY);
    let _ = pqcore_xmss::state::StateRecord::decode(data, &KEY);
});
