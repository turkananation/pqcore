#![no_main]

// REQ: PQC-ALG-004

use libfuzzer_sys::fuzz_target;
use pqcore_xmss::kernel::PortableXmssKernel;
use pqcore_xmss::params::XmssSpec;
use pqcore_xmss::xmssmt;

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
    let mut chosen = None;
    let mut seen = 0_usize;
    for spec in XmssSpec::CATALOG {
        if spec.layers > 1 {
            if seen == selector % 32 {
                chosen = Some(spec);
                break;
            }
            seen += 1;
        }
    }
    let spec = chosen.unwrap_or(XmssSpec::new(
        0x01,
        pqcore_xmss::params::XmssHash::Sha2_256,
        20,
        2,
    ));
    let mut public_key = vec![0_u8; spec.public_key_bytes()];
    fill(&mut public_key, data, 0x44);
    public_key[3] = u8::try_from(spec.oid).unwrap_or(1);
    let mut signature = vec![0_u8; spec.signature_bytes()];
    fill(&mut signature, data.get(1..).unwrap_or_default(), 0x66);
    let message = data.get(2..).unwrap_or_default();
    let kernel = PortableXmssKernel::new();
    let _ = xmssmt::verify(&kernel, spec, &public_key, message, &signature);
    let _ = xmssmt::signature_index(spec, &signature);
});
