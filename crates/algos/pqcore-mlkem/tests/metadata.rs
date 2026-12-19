//! ML-KEM public metadata and container contract tests.

use pqcore_mlkem::{
    Ciphertext, EncapsulationKey, MlKem512, MlKem512Ciphertext, MlKem512EncapsulationKey, MlKem768,
    MlKem768Ciphertext, MlKem768EncapsulationKey, MlKem1024, MlKem1024Ciphertext,
    MlKem1024EncapsulationKey,
};
use pqcore_types::traits::Kem;
use pqcore_types::{ErrorCode, ParameterSet, Result};

// REQ: PQC-ALG-001
#[test]
fn parameter_metadata_matches_fips_203_and_registry() {
    assert_eq!(MlKem512::ALG_ID.raw(), 1);
    assert_eq!(MlKem512::NAME, "ML-KEM-512");
    assert_eq!(MlKem512::SECURITY_CATEGORY, 1);
    assert_eq!(MlKem512::PUBLIC_KEY_BYTES, 800);
    assert_eq!(MlKem512::SECRET_KEY_BYTES, 1632);
    assert_eq!(<MlKem512 as Kem>::CIPHERTEXT_BYTES, 768);
    assert_eq!(<MlKem512 as Kem>::SHARED_SECRET_BYTES, 32);

    assert_eq!(MlKem768::ALG_ID.raw(), 2);
    assert_eq!(MlKem768::NAME, "ML-KEM-768");
    assert_eq!(MlKem768::SECURITY_CATEGORY, 3);
    assert_eq!(MlKem768::PUBLIC_KEY_BYTES, 1184);
    assert_eq!(MlKem768::SECRET_KEY_BYTES, 2400);
    assert_eq!(<MlKem768 as Kem>::CIPHERTEXT_BYTES, 1088);
    assert_eq!(<MlKem768 as Kem>::SHARED_SECRET_BYTES, 32);

    assert_eq!(MlKem1024::ALG_ID.raw(), 3);
    assert_eq!(MlKem1024::NAME, "ML-KEM-1024");
    assert_eq!(MlKem1024::SECURITY_CATEGORY, 5);
    assert_eq!(MlKem1024::PUBLIC_KEY_BYTES, 1568);
    assert_eq!(MlKem1024::SECRET_KEY_BYTES, 3168);
    assert_eq!(<MlKem1024 as Kem>::CIPHERTEXT_BYTES, 1568);
    assert_eq!(<MlKem1024 as Kem>::SHARED_SECRET_BYTES, 32);
}

// REQ: PQC-ALG-001
#[test]
fn encapsulation_key_containers_enforce_fixed_lengths() -> Result<()> {
    let key512 = MlKem512EncapsulationKey::from_bytes(&[0x11_u8; 800])?;
    assert_eq!(key512.as_bytes().len(), 800);
    assert_eq!(key512.as_ref(), key512.as_bytes());
    assert_eq!(
        MlKem512EncapsulationKey::from_bytes(&[0_u8; 799])
            .err()
            .map(|e| e.code()),
        Some(ErrorCode::InvalidLength)
    );
    assert_eq!(
        MlKem512EncapsulationKey::from_bytes(&[0_u8; 801])
            .err()
            .map(|e| e.code()),
        Some(ErrorCode::InvalidLength)
    );

    let key768 = MlKem768EncapsulationKey::from_bytes(&[0x22_u8; 1184])?;
    assert_eq!(key768.as_ref().len(), 1184);
    let key1024 = MlKem1024EncapsulationKey::from_bytes(&[0x33_u8; 1568])?;
    assert_eq!(key1024.as_ref().len(), 1568);

    let generic = EncapsulationKey::<800>::from_bytes(&[0x44_u8; 800])?;
    assert_eq!(generic.as_bytes().len(), 800);
    Ok(())
}

// REQ: PQC-ALG-001
#[test]
fn ciphertext_containers_enforce_fixed_lengths() -> Result<()> {
    let ct512 = MlKem512Ciphertext::from_bytes(&[0x55_u8; 768])?;
    assert_eq!(ct512.as_bytes().len(), 768);
    assert_eq!(ct512.as_ref(), ct512.as_bytes());
    assert_eq!(
        MlKem512Ciphertext::from_bytes(&[0_u8; 767])
            .err()
            .map(|e| e.code()),
        Some(ErrorCode::InvalidLength)
    );
    let ct768 = MlKem768Ciphertext::from_bytes(&[0x66_u8; 1088])?;
    assert_eq!(ct768.as_ref().len(), 1088);
    let ct1024 = MlKem1024Ciphertext::from_bytes(&[0x77_u8; 1568])?;
    assert_eq!(ct1024.as_ref().len(), 1568);
    let generic = Ciphertext::<768>::from_bytes(&[0x88_u8; 768])?;
    assert_eq!(generic.as_bytes().len(), 768);
    Ok(())
}
