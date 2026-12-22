//! ML-KEM input validation and implicit-rejection boundary tests.

use pqcore_mlkem::{
    MlKem512, MlKem512Ciphertext, MlKem512EncapsulationKey, MlKem768, MlKem768Ciphertext,
    MlKem768EncapsulationKey, MlKem1024, MlKem1024Ciphertext, MlKem1024EncapsulationKey,
};
use pqcore_secret::SecretBytes;
use pqcore_types::{ErrorCode, Result};

fn set_first_coefficient_out_of_range(bytes: &mut [u8]) -> bool {
    let Some((first, rest)) = bytes.split_first_mut() else {
        return false;
    };
    let Some(second) = rest.first_mut() else {
        return false;
    };
    *first = 0x01;
    *second = (*second & 0xF0) | 0x0D;
    true
}

fn secret_512(bytes: &[u8]) -> Result<SecretBytes<1632>> {
    let array: [u8; 1632] = bytes
        .try_into()
        .map_err(|_| pqcore_types::Error::invalid_length(0x0A30))?;
    Ok(SecretBytes::from_array(array))
}

fn secret_768(bytes: &[u8]) -> Result<SecretBytes<2400>> {
    let array: [u8; 2400] = bytes
        .try_into()
        .map_err(|_| pqcore_types::Error::invalid_length(0x0A31))?;
    Ok(SecretBytes::from_array(array))
}

fn secret_1024(bytes: &[u8]) -> Result<SecretBytes<3168>> {
    let array: [u8; 3168] = bytes
        .try_into()
        .map_err(|_| pqcore_types::Error::invalid_length(0x0A32))?;
    Ok(SecretBytes::from_array(array))
}

fn check_modulus_512(pk: &MlKem512EncapsulationKey) -> Result<()> {
    let mut malformed = pk.as_bytes().to_vec();
    assert!(set_first_coefficient_out_of_range(&mut malformed));
    assert_eq!(
        MlKem512::validate_encapsulation_key(&malformed)
            .err()
            .map(|e| e.code()),
        Some(ErrorCode::OutOfRange)
    );
    let bad_key = MlKem512EncapsulationKey::from_bytes(&malformed)?;
    assert_eq!(
        MlKem512::encaps_derand(&bad_key, &[3_u8; 32])
            .err()
            .map(|e| e.code()),
        Some(ErrorCode::OutOfRange)
    );
    Ok(())
}

fn check_modulus_768(pk: &MlKem768EncapsulationKey) -> Result<()> {
    let mut malformed = pk.as_bytes().to_vec();
    assert!(set_first_coefficient_out_of_range(&mut malformed));
    assert_eq!(
        MlKem768::validate_encapsulation_key(&malformed)
            .err()
            .map(|e| e.code()),
        Some(ErrorCode::OutOfRange)
    );
    let bad_key = MlKem768EncapsulationKey::from_bytes(&malformed)?;
    assert_eq!(
        MlKem768::encaps_derand(&bad_key, &[6_u8; 32])
            .err()
            .map(|e| e.code()),
        Some(ErrorCode::OutOfRange)
    );
    Ok(())
}

fn check_modulus_1024(pk: &MlKem1024EncapsulationKey) -> Result<()> {
    let mut malformed = pk.as_bytes().to_vec();
    assert!(set_first_coefficient_out_of_range(&mut malformed));
    assert_eq!(
        MlKem1024::validate_encapsulation_key(&malformed)
            .err()
            .map(|e| e.code()),
        Some(ErrorCode::OutOfRange)
    );
    let bad_key = MlKem1024EncapsulationKey::from_bytes(&malformed)?;
    assert_eq!(
        MlKem1024::encaps_derand(&bad_key, &[9_u8; 32])
            .err()
            .map(|e| e.code()),
        Some(ErrorCode::OutOfRange)
    );
    Ok(())
}

// REQ: PQC-ALG-001
#[test]
fn encapsulation_key_validation_rejects_length_and_modulus_errors() -> Result<()> {
    // Full keygen and encapsulation are far beyond Miri's interpreter budget.
    // Under Miri validation and early modulus rejection are exercised with
    // synthetic encodings; the full keygen path runs on normal targets.
    #[cfg(miri)]
    {
        let zero512 = MlKem512EncapsulationKey::from_bytes(&[0_u8; 800])?;
        assert_eq!(
            MlKem512::validate_encapsulation_key(zero512.as_bytes()),
            Ok(())
        );
        assert_eq!(
            MlKem512::validate_encapsulation_key(zero512.as_bytes().get(..799).unwrap_or_default())
                .err()
                .map(|e| e.code()),
            Some(ErrorCode::InvalidLength)
        );
        let mut extended = zero512.as_bytes().to_vec();
        extended.push(0);
        assert_eq!(
            MlKem512::validate_encapsulation_key(&extended)
                .err()
                .map(|e| e.code()),
            Some(ErrorCode::InvalidLength)
        );
        check_modulus_512(&zero512)?;
        let zero768 = MlKem768EncapsulationKey::from_bytes(&[0_u8; 1184])?;
        check_modulus_768(&zero768)?;
        let zero1024 = MlKem1024EncapsulationKey::from_bytes(&[0_u8; 1568])?;
        check_modulus_1024(&zero1024)?;
        Ok(())
    }
    #[cfg(not(miri))]
    {
        let (pk512, _) = MlKem512::keygen_derand(&[1_u8; 32], &[2_u8; 32])?;
        assert_eq!(
            MlKem512::validate_encapsulation_key(pk512.as_bytes()),
            Ok(())
        );
        assert_eq!(
            MlKem512::validate_encapsulation_key(pk512.as_bytes().get(..799).unwrap_or_default())
                .err()
                .map(|e| e.code()),
            Some(ErrorCode::InvalidLength)
        );
        let mut extended = pk512.as_bytes().to_vec();
        extended.push(0);
        assert_eq!(
            MlKem512::validate_encapsulation_key(&extended)
                .err()
                .map(|e| e.code()),
            Some(ErrorCode::InvalidLength)
        );
        check_modulus_512(&pk512)?;
        let (pk768, _) = MlKem768::keygen_derand(&[4_u8; 32], &[5_u8; 32])?;
        check_modulus_768(&pk768)?;
        let (pk1024, _) = MlKem1024::keygen_derand(&[7_u8; 32], &[8_u8; 32])?;
        check_modulus_1024(&pk1024)?;
        Ok(())
    }
}

// REQ: PQC-ALG-001
#[test]
fn decapsulation_key_validation_checks_length_and_public_key() -> Result<()> {
    #[cfg(miri)]
    let source = vec![0_u8; 1632];
    #[cfg(not(miri))]
    let source = MlKem512::keygen_derand(&[11_u8; 32], &[12_u8; 32])?
        .1
        .as_secret_slice()
        .to_vec();
    let short = source.get(..1631);
    assert_eq!(
        MlKem512::validate_decapsulation_key(short.unwrap_or_default())
            .err()
            .map(|e| e.code()),
        Some(ErrorCode::InvalidLength)
    );
    let mut corrupted_pk = source.clone();
    let pk_offset = 2_usize.wrapping_mul(384);
    let embedded = corrupted_pk
        .get_mut(pk_offset..)
        .ok_or(pqcore_types::Error::internal(0x0A33))?;
    assert!(set_first_coefficient_out_of_range(embedded));
    assert_eq!(
        MlKem512::validate_decapsulation_key(&corrupted_pk)
            .err()
            .map(|e| e.code()),
        Some(ErrorCode::OutOfRange)
    );
    #[cfg(not(miri))]
    assert_eq!(MlKem512::validate_decapsulation_key(&source), Ok(()));
    Ok(())
}

// REQ: PQC-ALG-001
fn short_decapsulation_keys_are_rejected() {
    let short768 = [0_u8; 2399];
    let short1024 = [0_u8; 3167];
    assert_eq!(
        MlKem768::validate_decapsulation_key(&short768)
            .err()
            .map(|e| e.code()),
        Some(ErrorCode::InvalidLength)
    );
    assert_eq!(
        MlKem1024::validate_decapsulation_key(&short1024)
            .err()
            .map(|e| e.code()),
        Some(ErrorCode::InvalidLength)
    );
}

// REQ: PQC-ALG-001
#[test]
fn decapsulation_key_validation_checks_hash_and_levels() -> Result<()> {
    // Under Miri secret-key validation is exercised on synthetic encodings;
    // the full seeded keygen/encaps/decaps path runs on normal targets.
    #[cfg(miri)]
    let source = vec![0_u8; 1632];
    #[cfg(not(miri))]
    let source = MlKem512::keygen_derand(&[11_u8; 32], &[12_u8; 32])?
        .1
        .as_secret_slice()
        .to_vec();
    let mut corrupted_hash = source.clone();
    let hash_offset = 1632_usize
        .checked_sub(64)
        .ok_or(pqcore_types::Error::internal(0x0A34))?;
    let hash_byte = corrupted_hash
        .get_mut(hash_offset)
        .ok_or(pqcore_types::Error::internal(0x0A35))?;
    *hash_byte ^= 0x01;
    assert_eq!(
        MlKem512::validate_decapsulation_key(&corrupted_hash)
            .err()
            .map(|e| e.code()),
        Some(ErrorCode::AuthenticationFailed)
    );
    let bad_secret = secret_512(&corrupted_hash)?;
    let ct = MlKem512Ciphertext::from_bytes(&[0_u8; 768])?;
    assert_eq!(
        MlKem512::decaps(&bad_secret, &ct).err().map(|e| e.code()),
        Some(ErrorCode::AuthenticationFailed)
    );
    short_decapsulation_keys_are_rejected();
    #[cfg(not(miri))]
    {
        let (pk512, sk512) = MlKem512::keygen_derand(&[11_u8; 32], &[12_u8; 32])?;
        assert_eq!(
            MlKem512::validate_decapsulation_key(sk512.as_secret_slice()),
            Ok(())
        );
        let (ct, _) = MlKem512::encaps_derand(&pk512, &[13_u8; 32])?;
        let valid = MlKem512::decaps(&sk512, &ct)?;
        assert_eq!(valid.as_secret_slice().len(), 32);
        let (_, sk768) = MlKem768::keygen_derand(&[14_u8; 32], &[15_u8; 32])?;
        let (_, sk1024) = MlKem1024::keygen_derand(&[16_u8; 32], &[17_u8; 32])?;
        assert_eq!(
            MlKem768::validate_decapsulation_key(sk768.as_secret_slice()),
            Ok(())
        );
        assert_eq!(
            MlKem1024::validate_decapsulation_key(sk1024.as_secret_slice()),
            Ok(())
        );
    }
    Ok(())
}

// REQ: PQC-ALG-001
#[test]
fn ciphertext_validation_is_length_only_and_wrappers_are_strict() -> Result<()> {
    let bytes = [0xFF_u8; 768];
    assert_eq!(MlKem512::validate_ciphertext(&bytes), Ok(()));
    assert_eq!(
        MlKem512::validate_ciphertext(bytes.get(..767).unwrap_or_default())
            .err()
            .map(|e| e.code()),
        Some(ErrorCode::InvalidLength)
    );
    assert_eq!(
        MlKem512Ciphertext::from_bytes(bytes.get(..767).unwrap_or_default())
            .err()
            .map(|e| e.code()),
        Some(ErrorCode::InvalidLength)
    );
    assert_eq!(
        MlKem768::validate_ciphertext(&[0_u8; 1087])
            .err()
            .map(|e| e.code()),
        Some(ErrorCode::InvalidLength)
    );
    assert_eq!(
        MlKem1024::validate_ciphertext(&[0_u8; 1567])
            .err()
            .map(|e| e.code()),
        Some(ErrorCode::InvalidLength)
    );

    #[cfg(not(miri))]
    {
        let (pk, sk) = MlKem512::keygen_derand(&[21_u8; 32], &[22_u8; 32])?;
        let (ct, _) = MlKem512::encaps_derand(&pk, &[23_u8; 32])?;
        assert_eq!(MlKem512::validate_ciphertext(ct.as_bytes()), Ok(()));
        let ct_all_ones = MlKem512Ciphertext::from_bytes(&bytes)?;
        let rejected = MlKem512::decaps(&sk, &ct_all_ones)?;
        assert_eq!(rejected.as_secret_slice().len(), 32);
    }
    Ok(())
}

// REQ: PQC-ALG-001
#[test]
fn lenient_secret_key_coefficients_are_preserved_for_dart_compatibility() -> Result<()> {
    // Under Miri only the fixed secret-key wrapper contract is exercised; the
    // full keygen/encaps/decaps leniency check runs on normal targets.
    #[cfg(miri)]
    {
        let mut bytes = vec![0_u8; 2400];
        assert!(set_first_coefficient_out_of_range(&mut bytes));
        let lenient = secret_768(&bytes)?;
        assert_eq!(lenient.as_secret_slice().len(), 2400);
        assert!(secret_768(&bytes.get(..2399).unwrap_or_default()).is_err());
        Ok(())
    }
    #[cfg(not(miri))]
    {
        let (pk, sk) = MlKem768::keygen_derand(&[31_u8; 32], &[32_u8; 32])?;
        let (ct, shared) = MlKem768::encaps_derand(&pk, &[33_u8; 32])?;
        let valid = MlKem768::decaps(&sk, &ct)?;
        assert_eq!(valid.as_secret_slice(), shared.as_secret_slice());

        let mut modified = sk.as_secret_slice().to_vec();
        assert!(set_first_coefficient_out_of_range(&mut modified));
        let lenient = secret_768(&modified)?;
        assert_eq!(
            MlKem768::validate_decapsulation_key(lenient.as_secret_slice()),
            Ok(())
        );
        let output = MlKem768::decaps(&lenient, &ct)?;
        assert_eq!(output.as_secret_slice().len(), 32);
        Ok(())
    }
}

// REQ: PQC-ALG-001
#[test]
fn typed_ciphertext_wrappers_reject_wrong_lengths_at_construction() -> Result<()> {
    let ct512 = MlKem512Ciphertext::from_bytes(&[0_u8; 768])?;
    assert_eq!(ct512.as_bytes().len(), 768);
    let ct768 = MlKem768Ciphertext::from_bytes(&[0_u8; 1088])?;
    assert_eq!(ct768.as_bytes().len(), 1088);
    let ct1024 = MlKem1024Ciphertext::from_bytes(&[0_u8; 1568])?;
    assert_eq!(ct1024.as_bytes().len(), 1568);
    assert!(MlKem768Ciphertext::from_bytes(&[0_u8; 1089]).is_err());
    assert!(MlKem1024Ciphertext::from_bytes(&[0_u8; 1567]).is_err());
    let _ = secret_1024(&[0_u8; 3168])?;
    Ok(())
}
