#![no_main]

//! Hash-to-point over arbitrary input must stay in range and terminate.

use libfuzzer_sys::fuzz_target;
use pqcore_fndsa::hash::hash_to_point_vartime;
use pqcore_hash::Shake256;

fuzz_target!(|data: &[u8]| {
    let Ok(mut hasher) = Shake256::new() else {
        return;
    };
    if hasher.update(data).is_err() {
        return;
    }
    let Ok(mut reader) = hasher.finalize() else {
        return;
    };
    let mut point = [0_u16; 64];
    if hash_to_point_vartime(&mut reader, &mut point).is_ok() {
        assert!(point.iter().all(|value| *value < 12_289));
    }
});
