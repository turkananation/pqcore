//! Board-callback tests for the bare-metal platform adapter on a normal host.

use std::cell::Cell;

use pqcore_module::integrity::IntegrityRegion;
use pqcore_platform_baremetal::{BoardEntropy, board_integrity_region};
use pqcore_types::Entropy;

// REQ: PQC-PORT-006
#[test]
fn board_entropy_forwards_to_the_board_callback() -> pqcore_types::Result<()> {
    let calls = Cell::new(0_u32);
    let mut source = BoardEntropy::new(|out: &mut [u8]| {
        calls.set(calls.get() + 1);
        out.fill(0xA5);
        Ok(())
    });
    let mut first = [0_u8; 32];
    source.fill(&mut first)?;
    assert!(first.iter().all(|byte| *byte == 0xA5));
    assert_eq!(calls.get(), 1);

    let mut failing =
        BoardEntropy::new(|_out: &mut [u8]| Err(pqcore_types::Error::entropy_failure(0x0F12)));
    let mut blocked = [0_u8; 8];
    assert!(failing.fill(&mut blocked).is_err());
    Ok(())
}

// REQ: PQC-PORT-006
#[test]
fn board_integrity_region_reads_the_mapped_image() -> pqcore_types::Result<()> {
    let image = b"mapped image";
    let expected = [9_u8; 32];
    let mut region = board_integrity_region(image, &expected);
    let mut buffer = [0_u8; 12];
    let read = region.read(&mut buffer)?;
    assert_eq!(read, image.len());
    assert_eq!(buffer.get(..read), Some(image.as_slice()));
    assert_eq!(region.expected_digest(), &expected);
    Ok(())
}
