//! Module lifecycle, integrity, self-test, and service tests.

use pqcore_drbg::EntropySource;
use pqcore_hash::Sha256;
use pqcore_module::Module;
use pqcore_module::ServiceOutput;
use pqcore_module::integrity::SliceIntegrityRegion;
use pqcore_module::lifecycle::LifecycleState;
use pqcore_types::{ErrorCode, Result, ServiceIndicator};

struct FixedEntropy;

impl EntropySource for FixedEntropy {
    fn fill(&mut self, out: &mut [u8]) -> Result<()> {
        out.fill(0x5A);
        Ok(())
    }
}

struct FailingEntropy;

impl EntropySource for FailingEntropy {
    fn fill(&mut self, _out: &mut [u8]) -> Result<()> {
        Err(pqcore_types::Error::entropy_failure(1))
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
        // NIST-approved algorithms report Approved with committed evidence.
        assert_eq!(service.indicator(), ServiceIndicator::Approved);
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
fn failed_reseed_latches_the_error_state() -> Result<()> {
    let mut module = initialized()?;
    {
        let mut operational = module.operational()?;
        assert!(operational.reseed(&mut FailingEntropy).is_err());
    }
    assert_eq!(module.state(), LifecycleState::Error);
    assert_eq!(
        module.error().map(|error| error.code()),
        Some(ErrorCode::EntropyFailure)
    );
    assert!(module.operational().is_err());
    Ok(())
}

// REQ: PQC-FIPS-002
#[test]
fn service_output_layout_is_stable() {
    let output = ServiceOutput::new(ServiceIndicator::Approved, 7);
    assert_eq!(output.indicator(), ServiceIndicator::Approved);
    assert_eq!(output.written(), 7);
    assert_eq!(output.reserved(), [0; 3]);
    assert_eq!(core::mem::size_of::<ServiceOutput>(), 8);
}

// REQ: PQC-ALG-006
#[test]
fn sha2_family_services_match_known_answers() -> Result<()> {
    let mut module = initialized()?;
    let mut operational = module.operational()?;
    let mut sha512 = [0_u8; 64];
    let service = operational.sha512(b"abc", &mut sha512)?;
    assert_eq!(service.written(), 64);
    assert!(sha512.starts_with(&[0xDD, 0xAF, 0x35, 0xA1]));
    let mut sha224 = [0_u8; 28];
    operational.sha224(b"abc", &mut sha224)?;
    assert!(sha224.starts_with(&[0x23, 0x09, 0x7D, 0x22]));
    let mut sha384 = [0_u8; 48];
    operational.sha384(b"abc", &mut sha384)?;
    assert!(sha384.starts_with(&[0xCB, 0x00, 0x75, 0x3F]));
    let mut sha512_224 = [0_u8; 28];
    operational.sha512_224(b"abc", &mut sha512_224)?;
    assert!(sha512_224.starts_with(&[0x46, 0x34, 0x27, 0x0F]));
    let mut sha512_256 = [0_u8; 32];
    operational.sha512_256(b"abc", &mut sha512_256)?;
    assert!(sha512_256.starts_with(&[0x53, 0x04, 0x8E, 0x26]));
    Ok(())
}
