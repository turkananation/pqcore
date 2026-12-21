#![no_main]

//! The compressed-signature decoder must reject arbitrary bytes without
//! panicking and never read out of bounds.

use libfuzzer_sys::fuzz_target;
use pqcore_fndsa::engine::decode_compressed_signature;

fuzz_target!(|data: &[u8]| {
    let _ = decode_compressed_signature::<512>(data, 9);
    let _ = decode_compressed_signature::<1024>(data, 10);
});
