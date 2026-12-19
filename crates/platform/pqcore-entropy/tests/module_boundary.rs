//! Module-boundary integration of checked entropy and DRBG instantiation.

use pqcore_entropy::{CheckedEntropy, HealthTestConfig, RawEntropySource};
use pqcore_hash::Sha256;
use pqcore_module::Module;
use pqcore_module::integrity::SliceIntegrityRegion;
use pqcore_module::lifecycle::LifecycleState;
use pqcore_types::error::Error;
use pqcore_types::{ErrorCode, Result};

struct RawMock {
    state: u32,
    fail: bool,
}

impl RawMock {
    const fn pseudo_random(seed: u32) -> Self {
        Self {
            state: seed,
            fail: false,
        }
    }
}

impl RawEntropySource for RawMock {
    fn fill_raw(&mut self, out: &mut [u8]) -> Result<()> {
        if self.fail {
            return Err(Error::entropy_failure(0x0E50));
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

fn digest(image: &[u8]) -> Result<[u8; 32]> {
    let mut hasher = Sha256::new();
    hasher.update(image)?;
    hasher.digest()
}

fn self_tested_module() -> Result<Module> {
    let image = b"pqcore-entropy-module-image";
    let expected = digest(image)?;
    let mut module = Module::new();
    let mut region = SliceIntegrityRegion::new(image, &expected);
    module.integrity_check(&mut region)?;
    module.run_self_tests()?;
    Ok(module)
}

// REQ: PQC-FIPS-009
#[test]
fn checked_entropy_seeds_drbg_through_module_boundary() -> Result<()> {
    let mut module = self_tested_module()?;
    let mut entropy = CheckedEntropy::new(
        RawMock::pseudo_random(0xABCD_1234),
        HealthTestConfig::default(),
        b"module-boundary",
    )?;
    module.instantiate_drbg(&mut entropy)?;
    module.finalize()?;
    assert_eq!(module.state(), LifecycleState::Operational);
    assert!(entropy.started());
    let mut first = [0_u8; 32];
    let mut second = [0_u8; 32];
    let mut operational = module.operational()?;
    operational.random_bytes(&mut first)?;
    operational.random_bytes(&mut second)?;
    assert_ne!(first, second);
    Ok(())
}

// REQ: PQC-FIPS-009
#[test]
fn entropy_startup_failure_latches_module_error_state() -> Result<()> {
    let mut module = self_tested_module()?;
    let mut entropy = CheckedEntropy::new(
        RawMock {
            state: 0,
            fail: true,
        },
        HealthTestConfig::default(),
        b"module-boundary",
    )?;
    let result = module.instantiate_drbg(&mut entropy);
    assert_eq!(
        result.err().map(|error| error.code()),
        Some(ErrorCode::EntropyFailure)
    );
    assert_eq!(module.state(), LifecycleState::Error);
    assert!(entropy.latched());
    assert!(module.operational().is_err());
    let retry = CheckedEntropy::new(
        RawMock::pseudo_random(0x1),
        HealthTestConfig::default(),
        b"module-boundary",
    )?;
    let mut retry = retry;
    assert!(module.instantiate_drbg(&mut retry).is_err());
    assert_eq!(module.state(), LifecycleState::Error);
    Ok(())
}
