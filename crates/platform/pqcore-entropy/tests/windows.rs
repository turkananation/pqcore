//! Windows OS CSPRNG callback adapter tests.

use pqcore_entropy::WindowsCsprng;
use pqcore_types::error::Error;
use pqcore_types::traits::Entropy;
use pqcore_types::{ErrorCode, Result};

fn system_callback(out: &mut [u8]) -> Result<()> {
    for (index, slot) in out.iter_mut().enumerate() {
        *slot = u8::try_from(index & 0xFF).unwrap_or_default();
    }
    Ok(())
}

fn failing_callback(_out: &mut [u8]) -> Result<()> {
    Err(Error::entropy_failure(0x0E60))
}

// REQ: PQC-PORT-006
#[test]
fn windows_callback_fills_and_propagates_errors() -> Result<()> {
    let mut windows = WindowsCsprng::new(system_callback);
    let mut out = [0_u8; 24];
    windows.fill(&mut out)?;
    assert_eq!(out.first().copied(), Some(0));
    assert_eq!(out.last().copied(), Some(23));

    let mut failing = WindowsCsprng::new(failing_callback);
    let mut blocked = [0xAA_u8; 8];
    assert_eq!(
        failing.fill(&mut blocked).err().map(|error| error.code()),
        Some(ErrorCode::EntropyFailure)
    );
    assert!(
        blocked.iter().all(|byte| *byte == 0),
        "failed Windows entropy must zeroize the output"
    );
    Ok(())
}
