#![no_main]

// REQ: PQC-ALG-004

use libfuzzer_sys::fuzz_target;
use pqcore_xmss::kernel::PortableXmssKernel;
use pqcore_xmss::params::XmssSpec;
use pqcore_xmss::xmss;

const MAX_INPUT: usize = 1 << 20;

fn fill(out: &mut [u8], data: &[u8], salt: u8) {
    for (index, byte) in out.iter_mut().enumerate() {
        *byte = data.get(index % data.len().max(1)).copied().unwrap_or(0) ^ salt;
    }
}

fuzz_target!(|data: &[u8]| {
    if data.len() > MAX_INPUT {
        return;
    }
    let selector = usize::from(data.first().copied().unwrap_or(0));
    let spec = match XmssSpec::CATALOG.get(selector % XmssSpec::CATALOG.len()) {
        Some(spec) if spec.layers == 1 => *spec,
        _ => XmssSpec::new(0x01, pqcore_xmss::params::XmssHash::Sha2_256, 10, 1),
    };
    let mut public_key = vec![0_u8; spec.public_key_bytes()];
    fill(&mut public_key, data, 0x11);
    public_key[3] = u8::try_from(spec.oid).unwrap_or(1);
    let mut signature = vec![0_u8; spec.signature_bytes()];
    fill(&mut signature, data.get(1..).unwrap_or_default(), 0x22);
    let message = data.get(2..).unwrap_or_default();
    let kernel = PortableXmssKernel::new();
    let _ = xmss::verify(&kernel, spec, &public_key, message, &signature);
});
