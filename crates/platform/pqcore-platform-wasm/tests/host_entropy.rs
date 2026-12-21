//! Host-callback tests for the wasm platform adapter on a normal host.

use std::cell::Cell;

use pqcore_module::integrity::IntegrityRegion;
use pqcore_platform_wasm::{HostEntropy, host_integrity_region};
use pqcore_types::Entropy;

// REQ: PQC-PORT-006
#[test]
fn host_entropy_forwards_to_the_host_callback() -> pqcore_types::Result<()> {
    let calls = Cell::new(0_u32);
    let mut source = HostEntropy::new(|out: &mut [u8]| {
        calls.set(calls.get() + 1);
        out.fill(0x5A);
        Ok(())
    });
    let mut first = [0_u8; 16];
    source.fill(&mut first)?;
    assert!(first.iter().all(|byte| *byte == 0x5A));
    assert_eq!(calls.get(), 1);

    let mut failing =
        HostEntropy::new(|_out: &mut [u8]| Err(pqcore_types::Error::entropy_failure(0x0F11)));
    let mut blocked = [0_u8; 8];
    assert!(failing.fill(&mut blocked).is_err());
    Ok(())
}

// REQ: PQC-PORT-006
#[test]
fn host_integrity_region_reads_the_image_and_exposes_the_digest() -> pqcore_types::Result<()> {
    let image = b"host image";
    let expected = [7_u8; 32];
    let mut region = host_integrity_region(image, &expected);
    let mut buffer = [0_u8; 10];
    let read = region.read(&mut buffer)?;
    assert_eq!(read, image.len());
    assert_eq!(buffer.get(..read), Some(image.as_slice()));
    assert_eq!(region.expected_digest(), &expected);
    Ok(())
}
