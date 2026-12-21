//! Mobile OS CSPRNG callback and mixed-source tests.

use pqcore_entropy::{AndroidCsprng, IosCsprng, MixedEntropy};
use pqcore_types::error::Error;
use pqcore_types::traits::Entropy;
use pqcore_types::{ErrorCode, Result};

struct MockHardware {
    state: u32,
    fail: bool,
}

impl Entropy for MockHardware {
    fn fill(&mut self, out: &mut [u8]) -> Result<()> {
        if self.fail {
            return Err(Error::entropy_failure(0x0E40));
        }
        for slot in out.iter_mut() {
            self.state = self
                .state
                .wrapping_mul(1_664_525)
                .wrapping_add(1_013_904_223);
            *slot = u8::try_from(self.state.wrapping_shr(16) & 0xFF).unwrap_or_default();
        }
        Ok(())
    }
}

fn android_callback(out: &mut [u8]) -> Result<()> {
    for (index, slot) in out.iter_mut().enumerate() {
        *slot = u8::try_from(index & 0xFF).unwrap_or_default();
    }
    Ok(())
}

fn ios_callback(out: &mut [u8]) -> Result<()> {
    out.fill(0xA5);
    Ok(())
}

fn failing_callback(_out: &mut [u8]) -> Result<()> {
    Err(Error::entropy_failure(0x0E41))
}

// REQ: PQC-PORT-006
#[test]
fn android_and_ios_callbacks_fill_and_propagate_errors() -> Result<()> {
    let mut android = AndroidCsprng::new(android_callback);
    let mut first = [0_u8; 16];
    android.fill(&mut first)?;
    assert_eq!(first.first().copied(), Some(0));
    assert_eq!(first.last().copied(), Some(15));

    let mut ios = IosCsprng::new(ios_callback);
    let mut second = [0_u8; 16];
    ios.fill(&mut second)?;
    assert!(second.iter().all(|byte| *byte == 0xA5));

    let mut failing = AndroidCsprng::new(failing_callback);
    let mut out = [0xAA_u8; 16];
    assert_eq!(
        failing.fill(&mut out).err().map(|error| error.code()),
        Some(ErrorCode::EntropyFailure)
    );
    assert!(
        out.iter().all(|byte| *byte == 0),
        "failed Android entropy must zeroize the output"
    );
    Ok(())
}

// REQ: PQC-PORT-006
#[test]
fn mixed_entropy_requires_both_sources_and_produces_output() -> Result<()> {
    let mut mixed = MixedEntropy::new(
        AndroidCsprng::new(android_callback),
        MockHardware {
            state: 0x1111,
            fail: false,
        },
    );
    let mut first = [0_u8; 80];
    let mut second = [0_u8; 80];
    mixed.fill(&mut first)?;
    mixed.fill(&mut second)?;
    assert_ne!(first, second);
    assert!(first.iter().any(|byte| *byte != 0));

    let mut other = MixedEntropy::new(
        AndroidCsprng::new(android_callback),
        MockHardware {
            state: 0x2222,
            fail: false,
        },
    );
    let mut different = [0_u8; 80];
    other.fill(&mut different)?;
    assert_ne!(first, different);

    let mut broken = MixedEntropy::new(
        IosCsprng::new(ios_callback),
        MockHardware {
            state: 0x3333,
            fail: true,
        },
    );
    let mut out = [0xAA_u8; 32];
    assert_eq!(
        broken.fill(&mut out).err().map(|error| error.code()),
        Some(ErrorCode::EntropyFailure)
    );
    assert!(
        out.iter().all(|byte| *byte == 0),
        "failed mixed entropy must zeroize the output"
    );
    let mut empty = [];
    assert!(broken.fill(&mut empty).is_ok());
    Ok(())
}
