#![no_main]

// REQ: PQC-ALG-004

use libfuzzer_sys::fuzz_target;
use pqcore_lms::kernel::PortableLmsKernel;
use pqcore_lms::lms::{self, spec_from_typecodes};
use pqcore_lms::params::LmsSpec;

const MAX_INPUT: usize = 1 << 20;

fn fill(out: &mut [u8], data: &[u8], salt: u8) {
    for (index, byte) in out.iter_mut().enumerate() {
        *byte = data.get(index % data.len().max(1)).copied().unwrap_or(0) ^ salt;
    }
}

fn spec_for(selector: u8) -> LmsSpec {
    let (lms, ots) = match selector % 8 {
        0 => (0x05, 0x01),
        1 => (0x06, 0x04),
        2 => (0x0A, 0x05),
        3 => (0x0B, 0x08),
        4 => (0x0F, 0x09),
        5 => (0x10, 0x0C),
        6 => (0x14, 0x0D),
        _ => (0x18, 0x10),
    };
    spec_from_typecodes(lms, ots).unwrap_or(LmsSpec {
        ots: pqcore_lms::params::LmOtsParams::new(pqcore_lms::params::LmsHash::Sha256, 8),
        ots_typecode: 4,
        lms_typecode: 5,
        height: 5,
    })
}

fuzz_target!(|data: &[u8]| {
    if data.len() > MAX_INPUT {
        return;
    }
    let spec = spec_for(data.first().copied().unwrap_or(0));
    let n = spec.ots.n();
    let public_key_len = 24 + n;
    let signature_len = lms::tree_params(spec).signature_bytes();
    let mut public_key = [0_u8; 56];
    fill(&mut public_key[..public_key_len], data, 0x55);
    let mut signature = [0_u8; 9324];
    fill(
        &mut signature[..signature_len],
        data.get(1..).unwrap_or_default(),
        0xAA,
    );
    let message = data.get(2..).unwrap_or_default();
    let _ = lms::verify(
        &PortableLmsKernel::new(),
        &public_key[..public_key_len],
        message,
        &signature[..signature_len],
    );
});
