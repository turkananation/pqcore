#![no_main]

// REQ: PQC-ALG-004

use libfuzzer_sys::fuzz_target;
use pqcore_lms::hss;
use pqcore_lms::kernel::PortableLmsKernel;

const MAX_INPUT: usize = 1 << 20;
const MAX_SIGNATURE: usize = 75_000;

fn fill(out: &mut [u8], data: &[u8], salt: u8) {
    for (index, byte) in out.iter_mut().enumerate() {
        *byte = data
            .get(index % data.len().max(1))
            .copied()
            .unwrap_or(0)
            ^ salt;
    }
}

fuzz_target!(|data: &[u8]| {
    if data.len() > MAX_INPUT {
        return;
    }
    // A structurally plausible top key so the parser reaches the nested
    // level logic; the remaining bytes are arbitrary.
    let mut public_key = [0_u8; 60];
    let levels = data.first().copied().unwrap_or(0) % 9;
    public_key[3] = levels;
    public_key[4..8].copy_from_slice(&0x05_u32.to_be_bytes());
    public_key[8..12].copy_from_slice(&0x04_u32.to_be_bytes());
    fill(&mut public_key[12..], data, 0x33);
    let signature_len = data.len().min(MAX_SIGNATURE);
    let mut signature = vec![0_u8; signature_len];
    fill(&mut signature, data.get(1..).unwrap_or_default(), 0x77);
    let message = data.get(2..).unwrap_or_default();
    let _ = hss::verify(&PortableLmsKernel::new(), &public_key, message, &signature);
    let _ = hss::parse(&public_key, &signature);
});
