//! Module lifecycle, integrity, self-test, and service tests.

use crate::Module;
use crate::integrity::SliceIntegrityRegion;
use crate::lifecycle::LifecycleState;
use pqcore_drbg::EntropySource;
use pqcore_hash::Sha256;
use pqcore_types::{ErrorCode, Result, ServiceIndicator};

struct FixedEntropy;

impl EntropySource for FixedEntropy {
    fn fill(&mut self, out: &mut [u8]) -> Result<()> {
        out.fill(0x5A);
        Ok(())
    }
}

fn digest(image: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    if hasher.update(image).is_err() {
        return [0; 32];
    }
    hasher.digest().unwrap_or_default()
}

fn initialized() -> Result<Module> {
    let image = b"pqcore-module-image";
    let expected = digest(image);
    let mut module = Module::new();
    let mut region = SliceIntegrityRegion::new(image, &expected);
    module.integrity_check(&mut region)?;
    module.run_self_tests()?;
    module.instantiate_drbg(&mut FixedEntropy)?;
    module.finalize()?;
    Ok(module)
}

// REQ: PQC-FIPS-002
#[test]
fn services_require_the_operational_state() -> Result<()> {
    let mut module = Module::new();
    assert_eq!(module.state(), LifecycleState::Uninitialized);
    assert!(module.operational().is_err());

    let mut module = initialized()?;
    assert_eq!(module.state(), LifecycleState::Operational);
    {
        let mut operational = module.operational()?;
        let mut output = [0_u8; 32];
        let service = operational.sha256(b"abc", &mut output)?;
        assert_eq!(service.indicator(), ServiceIndicator::NonApproved);
        assert_eq!(service.written(), 32);
        assert_eq!(
            output,
            [
                0xBA, 0x78, 0x16, 0xBF, 0x8F, 0x01, 0xCF, 0xEA, 0x41, 0x41, 0x40, 0xDE, 0x5D, 0xAE,
                0x22, 0x23, 0xB0, 0x03, 0x61, 0xA3, 0x96, 0x17, 0x7A, 0x9C, 0xB4, 0x10, 0xFF, 0x61,
                0xF2, 0x00, 0x15, 0xAD,
            ]
        );
        assert!(operational.self_test().is_ok());
    }
    Ok(())
}

// REQ: PQC-FIPS-002
#[test]
fn integrity_failure_latches_the_error_state() {
    let image = b"tampered";
    let expected = [0_u8; 32];
    let mut module = Module::new();
    let mut region = SliceIntegrityRegion::new(image, &expected);
    assert!(module.integrity_check(&mut region).is_err());
    assert_eq!(module.state(), LifecycleState::Error);
    assert_eq!(
        module.error().map(|error| error.code()),
        Some(ErrorCode::IntegrityFailed)
    );
    assert!(module.operational().is_err());
    assert!(module.integrity_check(&mut region).is_err());
}

// REQ: PQC-FIPS-002
#[test]
fn out_of_order_transitions_are_rejected() {
    let mut module = Module::new();
    assert!(module.run_self_tests().is_err());
    assert!(module.finalize().is_err());
    assert!(module.instantiate_drbg(&mut FixedEntropy).is_err());

    let image = b"image";
    let expected = digest(image);
    let mut region = SliceIntegrityRegion::new(image, &expected);
    assert!(module.integrity_check(&mut region).is_ok());
    assert!(
        module.finalize().is_err(),
        "self-tests and DRBG are required"
    );
    assert!(module.run_self_tests().is_ok());
    assert!(module.finalize().is_err(), "DRBG is required");
    assert!(module.instantiate_drbg(&mut FixedEntropy).is_ok());
    assert!(module.finalize().is_ok());
}

// REQ: PQC-FIPS-002
#[test]
fn random_bytes_require_a_seeded_drbg() -> Result<()> {
    let mut module = initialized()?;
    let mut first = [0_u8; 32];
    let mut second = [0_u8; 32];
    {
        let mut operational = module.operational()?;
        operational.random_bytes(&mut first)?;
        operational.random_bytes(&mut second)?;
        assert_ne!(first, second);

        operational.zeroize()?;
        assert!(operational.random_bytes(&mut first).is_err());
        operational.reseed(&mut FixedEntropy)?;
        operational.random_bytes(&mut first)?;
    }
    Ok(())
}

// REQ: PQC-FIPS-002
#[test]
fn service_output_layout_is_stable() {
    let output = crate::ServiceOutput::new(ServiceIndicator::Approved, 7);
    assert_eq!(output.indicator(), ServiceIndicator::Approved);
    assert_eq!(output.written(), 7);
    assert_eq!(output.reserved(), [0; 3]);
    assert_eq!(core::mem::size_of::<crate::ServiceOutput>(), 8);
}
