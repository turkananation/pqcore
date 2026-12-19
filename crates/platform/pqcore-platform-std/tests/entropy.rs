//! Host platform adapter tests.

use pqcore_drbg::EntropySource;
use pqcore_platform_std::OsEntropy;

// REQ: PQC-PORT-006
#[test]
fn os_entropy_fills_buffers() -> pqcore_types::Result<()> {
    let mut source = OsEntropy::new()?;
    let mut first = [0_u8; 32];
    let mut second = [0_u8; 32];
    source.fill(&mut first)?;
    source.fill(&mut second)?;
    assert_ne!(first, second);
    assert!(first.iter().any(|byte| *byte != 0));
    Ok(())
}
