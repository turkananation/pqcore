//! Length validation and typed decoding of HQC encodings.

use pqcore_hqc::{
    Ciphertext, EncapsulationKey, Hqc128, Hqc128Ciphertext, Hqc128EncapsulationKey, Hqc192, Hqc256,
};
use pqcore_types::error::ErrorCode;
use pqcore_types::traits::Kem;
use pqcore_types::{ParameterSet, Result};

#[test]
fn encapsulation_key_length_is_checked() -> Result<()> {
    let bytes = [0_u8; 2241];
    let _key: Hqc128EncapsulationKey = EncapsulationKey::from_bytes(&bytes)?;
    let short = EncapsulationKey::<2241>::from_bytes(&bytes[..2240]);
    assert_eq!(
        short.err().map(|error| error.code()),
        Some(ErrorCode::InvalidLength)
    );
    Hqc128::validate_encapsulation_key(&bytes)?;
    assert_eq!(
        Hqc128::validate_encapsulation_key(&bytes[..100])
            .err()
            .map(|error| error.code()),
        Some(ErrorCode::InvalidLength)
    );
    Ok(())
}

#[test]
fn ciphertext_length_is_checked() -> Result<()> {
    let bytes = [0_u8; 4433];
    let _ciphertext: Hqc128Ciphertext = Ciphertext::from_bytes(&bytes)?;
    Hqc128::validate_ciphertext(&bytes)?;
    assert!(Hqc128::validate_ciphertext(&bytes[..4432]).is_err());
    let longer = [0_u8; 4434];
    assert!(Ciphertext::<4433>::from_bytes(&longer).is_err());
    Ok(())
}

#[test]
fn decapsulation_key_length_is_checked() -> Result<()> {
    Hqc128::validate_decapsulation_key(&[0_u8; 32])?;
    assert!(Hqc128::validate_decapsulation_key(&[0_u8; 31]).is_err());
    assert!(Hqc128::validate_decapsulation_key(&[0_u8; 33]).is_err());
    Ok(())
}

#[test]
fn sizes_match_the_specification() {
    assert_eq!(Hqc128::PUBLIC_KEY_BYTES, 2241);
    assert_eq!(Hqc128::SECRET_KEY_BYTES, 32);
    assert_eq!(<Hqc128 as Kem>::CIPHERTEXT_BYTES, 4433);
    assert_eq!(<Hqc128 as Kem>::SHARED_SECRET_BYTES, 32);
    assert_eq!(Hqc192::PUBLIC_KEY_BYTES, 4514);
    assert_eq!(<Hqc192 as Kem>::CIPHERTEXT_BYTES, 8978);
    assert_eq!(Hqc256::PUBLIC_KEY_BYTES, 7237);
    assert_eq!(<Hqc256 as Kem>::CIPHERTEXT_BYTES, 14421);
}

#[test]
fn as_ref_exposes_the_encoding() -> Result<()> {
    let key = EncapsulationKey::<2241>::from_bytes(&[7_u8; 2241])?;
    assert_eq!(key.as_ref().len(), 2241);
    assert_eq!(key.as_bytes().first(), Some(&7));
    let ciphertext = Ciphertext::<4433>::from_bytes(&[9_u8; 4433])?;
    assert_eq!(ciphertext.as_ref().len(), 4433);
    Ok(())
}
