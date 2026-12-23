//! ML-KEM services through the operational module boundary.

use pqcore_drbg::EntropySource;
use pqcore_hash::Sha256;
use pqcore_module::Module;
use pqcore_module::integrity::SliceIntegrityRegion;
use pqcore_module::self_test::SELF_TEST_COUNT;
use pqcore_types::{EntropyDeclaration, EntropySourceClass, ErrorCode, Result, ServiceIndicator};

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

fn initialized_with(declaration: Option<EntropyDeclaration>) -> Result<Module> {
    let image = b"pqcore-module-image";
    let expected = digest(image);
    let mut module = Module::new();
    let mut region = SliceIntegrityRegion::new(image, &expected);
    module.integrity_check(&mut region)?;
    module.run_self_tests()?;
    module.instantiate_drbg(&mut FixedEntropy)?;
    if let Some(declaration) = declaration {
        module.declare_entropy_source(declaration)?;
    }
    module.finalize()?;
    Ok(module)
}

fn declared(bits: u16) -> Result<Option<EntropyDeclaration>> {
    Ok(Some(EntropyDeclaration::new(
        EntropySourceClass::OsCsprng,
        bits,
    )?))
}

fn initialized() -> Result<Module> {
    initialized_with(declared(256)?)
}

// REQ: PQC-FIPS-002
#[test]
fn self_test_reports_all_casts() -> Result<()> {
    assert_eq!(SELF_TEST_COUNT, 21);
    let mut module = initialized()?;
    let mut operational = module.operational()?;
    let service = operational.self_test()?;
    assert_eq!(service.written(), u32::from(SELF_TEST_COUNT));
    assert_eq!(service.indicator(), ServiceIndicator::NonApproved);
    Ok(())
}

// REQ: PQC-ALG-001
#[test]
fn mlkem512_services_roundtrip_with_nonapproved_indicator() -> Result<()> {
    let mut module = initialized()?;
    let mut operational = module.operational()?;
    let (ek, dk, keygen) = operational.mlkem512_keygen()?;
    assert_eq!(keygen.indicator(), ServiceIndicator::NonApproved);
    assert_eq!(keygen.written(), 2432);
    let (ek_again, _dk_again, _) = operational.mlkem512_keygen()?;
    assert_ne!(ek.as_bytes(), ek_again.as_bytes());

    let (ct, shared, encaps) = operational.mlkem512_encaps(&ek)?;
    assert_eq!(encaps.indicator(), ServiceIndicator::NonApproved);
    assert_eq!(encaps.written(), 800);
    assert_eq!(ct.as_bytes().len(), 768);
    let (recovered, decaps) = operational.mlkem512_decaps(&dk, &ct)?;
    assert_eq!(decaps.indicator(), ServiceIndicator::NonApproved);
    assert_eq!(decaps.written(), 32);
    assert_eq!(recovered.as_secret_slice(), shared.as_secret_slice());
    Ok(())
}

// REQ: PQC-ALG-001
#[test]
fn mlkem768_and_1024_services_roundtrip() -> Result<()> {
    let mut module = initialized()?;
    let mut operational = module.operational()?;
    let (ek768, dk768, keygen768) = operational.mlkem768_keygen()?;
    assert_eq!(keygen768.written(), 3584);
    let (ct768, shared768, encaps768) = operational.mlkem768_encaps(&ek768)?;
    assert_eq!(encaps768.written(), 1120);
    let (recovered768, _) = operational.mlkem768_decaps(&dk768, &ct768)?;
    assert_eq!(recovered768.as_secret_slice(), shared768.as_secret_slice());

    let (ek1024, dk1024, keygen1024) = operational.mlkem1024_keygen()?;
    assert_eq!(keygen1024.written(), 4736);
    let (ct1024, shared1024, encaps1024) = operational.mlkem1024_encaps(&ek1024)?;
    assert_eq!(encaps1024.written(), 1600);
    let (recovered1024, _) = operational.mlkem1024_decaps(&dk1024, &ct1024)?;
    assert_eq!(
        recovered1024.as_secret_slice(),
        shared1024.as_secret_slice()
    );
    Ok(())
}

// REQ: PQC-FIPS-005
#[test]
fn mlkem_randomized_services_fail_closed_when_drbg_is_zeroized() -> Result<()> {
    let mut module = initialized()?;
    let mut operational = module.operational()?;
    let (ek, dk, _) = operational.mlkem768_keygen()?;
    let (ct, shared, _) = operational.mlkem768_encaps(&ek)?;
    operational.zeroize()?;

    let keygen = operational.mlkem768_keygen().map(|_| ());
    assert_eq!(
        keygen.err().map(|error| error.code()),
        Some(ErrorCode::EntropyFailure)
    );
    let encaps = operational.mlkem768_encaps(&ek).map(|_| ());
    assert_eq!(
        encaps.err().map(|error| error.code()),
        Some(ErrorCode::EntropyFailure)
    );
    let (recovered, _) = operational.mlkem768_decaps(&dk, &ct)?;
    assert_eq!(recovered.as_secret_slice(), shared.as_secret_slice());
    Ok(())
}

// REQ: PQC-FIPS-009
#[test]
fn keygen_requires_a_sufficient_entropy_declaration() -> Result<()> {
    let mut undeclared = initialized_with(None)?;
    let mut operational = undeclared.operational()?;
    assert_eq!(
        operational
            .mlkem512_keygen()
            .map(|_| ())
            .err()
            .map(|error| error.code()),
        Some(ErrorCode::InvalidState)
    );

    let mut insufficient = initialized_with(declared(255)?)?;
    assert_eq!(
        insufficient
            .declared_entropy()
            .map(|d| d.assessed_min_entropy_bits()),
        Some(255)
    );
    let mut operational = insufficient.operational()?;
    assert_eq!(
        operational
            .mlkem512_keygen()
            .map(|_| ())
            .err()
            .map(|error| error.code()),
        Some(ErrorCode::InvalidArgument)
    );

    let mut uninitialized = Module::new();
    let declaration = EntropyDeclaration::new(EntropySourceClass::OsCsprng, 256)?;
    assert_eq!(
        uninitialized
            .declare_entropy_source(declaration)
            .err()
            .map(|error| error.code()),
        Some(ErrorCode::InvalidState)
    );
    Ok(())
}

// REQ: PQC-FIPS-009
#[test]
fn test_mock_entropy_is_rejected_for_keygen() -> Result<()> {
    let declaration = EntropyDeclaration::new(EntropySourceClass::TestMock, 256)?;
    let mut module = initialized_with(Some(declaration))?;
    let mut operational = module.operational()?;
    assert_eq!(
        operational
            .mlkem512_keygen()
            .map(|_| ())
            .err()
            .map(|error| error.code()),
        Some(ErrorCode::InvalidArgument),
        "a deterministic mock must not pass the keygen gate"
    );
    Ok(())
}

// REQ: PQC-FIPS-009
#[cfg(feature = "test-entropy")]
#[test]
fn test_mock_entropy_is_accepted_with_the_test_feature() -> Result<()> {
    let declaration = EntropyDeclaration::new(EntropySourceClass::TestMock, 256)?;
    let mut module = initialized_with(Some(declaration))?;
    let mut operational = module.operational()?;
    assert!(operational.mlkem512_keygen().is_ok());
    Ok(())
}

// REQ: PQC-FIPS-005
#[test]
fn keygen_pairwise_consistency_holds_for_generated_keys() -> Result<()> {
    let mut module = initialized()?;
    let mut operational = module.operational()?;
    let (ek, dk, _) = operational.mlkem512_keygen()?;
    let (ct, shared, _) = operational.mlkem512_encaps(&ek)?;
    let (recovered, _) = operational.mlkem512_decaps(&dk, &ct)?;
    assert_eq!(recovered.as_secret_slice(), shared.as_secret_slice());
    Ok(())
}

// REQ: PQC-ALG-002
#[test]
fn mldsa_services_roundtrip_with_nonapproved_indicator() -> Result<()> {
    let mut module = initialized()?;
    let mut operational = module.operational()?;
    let (public_key, secret_key, keygen) = operational.mldsa44_keygen()?;
    assert_eq!(keygen.indicator(), ServiceIndicator::NonApproved);
    assert_eq!(keygen.written(), 3872);
    let (signature, sign) = operational.mldsa44_sign(&secret_key, b"message", b"ctx")?;
    assert_eq!(sign.written(), 2420);
    operational.mldsa44_verify(&public_key, b"message", b"ctx", &signature)?;
    assert!(
        operational
            .mldsa44_verify(&public_key, b"other", b"ctx", &signature)
            .is_err()
    );

    let (public_key65, secret_key65, _) = operational.mldsa65_keygen()?;
    let (signature65, _) = operational.mldsa65_sign(&secret_key65, b"m", b"")?;
    operational.mldsa65_verify(&public_key65, b"m", b"", &signature65)?;

    let (public_key87, secret_key87, _) = operational.mldsa87_keygen()?;
    let (signature87, _) = operational.mldsa87_sign(&secret_key87, b"m", b"")?;
    operational.mldsa87_verify(&public_key87, b"m", b"", &signature87)?;
    Ok(())
}
