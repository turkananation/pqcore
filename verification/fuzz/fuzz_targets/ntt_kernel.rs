#![no_main]

// REQ: PQC-VER-002

use libfuzzer_sys::fuzz_target;
use pqcore_math::{NttParams, intt, ntt};

struct FuzzParams;

impl NttParams for FuzzParams {
    const N: usize = 8;
    const MODULUS: u32 = 17;
    const ROOT: u32 = 2;
}

fuzz_target!(|data: &[u8]| {
    let mut values = [0_u32; 8];
    for (slot, byte) in values.iter_mut().zip(data.iter()) {
        *slot = u32::from(*byte).wrapping_rem(17);
    }
    let original = values;
    if ntt::<FuzzParams>(&mut values).is_ok() {
        assert!(values.iter().all(|value| *value < 17));
        if intt::<FuzzParams>(&mut values).is_ok() {
            assert_eq!(values, original, "NTT roundtrip must be exact");
        }
    }
});
