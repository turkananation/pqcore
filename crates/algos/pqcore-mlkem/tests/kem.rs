//! ML-KEM roundtrip, determinism, RBG, and implicit-rejection tests.

use pqcore_hash::Shake256;
use pqcore_mlkem::{
    MlKem512, MlKem512EncapsulationKey, MlKem768, MlKem768Ciphertext, MlKem768EncapsulationKey,
    MlKem1024, MlKem1024EncapsulationKey,
};
use pqcore_secret::SecretBytes;
use pqcore_types::traits::{Kem, Rbg};
use pqcore_types::{Error, ErrorCode, ParameterSet, Result};

struct CountingRbg {
    next: u8,
}

impl CountingRbg {
    const fn new() -> Self {
        Self { next: 1 }
    }
}

impl Rbg for CountingRbg {
    fn fill(&mut self, out: &mut [u8]) -> Result<()> {
        for slot in out.iter_mut() {
            *slot = self.next;
            self.next = self.next.wrapping_add(1);
        }
        Ok(())
    }
}

struct FailingRbg;

impl Rbg for FailingRbg {
    fn fill(&mut self, _out: &mut [u8]) -> Result<()> {
        Err(Error::entropy_failure(0x0A20))
    }
}

fn roundtrip<K>() -> Result<()>
where
    K: Kem<SharedSecret = SecretBytes<32>>,
{
    let mut rbg = CountingRbg::new();
    let (ek, dk) = K::keygen(&mut rbg)?;
    assert_eq!(ek.as_ref().len(), K::Params::PUBLIC_KEY_BYTES);
    let (ct, shared) = K::encaps(&ek, &mut rbg)?;
    assert_eq!(ct.as_ref().len(), K::CIPHERTEXT_BYTES);
    assert_eq!(shared.as_secret_slice().len(), K::SHARED_SECRET_BYTES);
    let recovered = K::decaps(&dk, &ct)?;
    assert_eq!(shared.as_secret_slice(), recovered.as_secret_slice());
    Ok(())
}

// REQ: PQC-ALG-001
#[test]
fn kem_trait_roundtrips_all_three_levels() -> Result<()> {
    roundtrip::<MlKem512>()?;
    roundtrip::<MlKem768>()?;
    roundtrip::<MlKem1024>()?;
    Ok(())
}

// REQ: PQC-ALG-001
#[test]
fn deterministic_entry_points_are_stable_across_all_levels() -> Result<()> {
    let d = [0x11_u8; 32];
    let z = [0x22_u8; 32];
    let message = [0x33_u8; 32];

    let (pk512, sk512) = MlKem512::keygen_derand(&d, &z)?;
    let (pk512_again, sk512_again) = MlKem512::keygen_derand(&d, &z)?;
    assert_eq!(pk512.as_bytes(), pk512_again.as_bytes());
    assert_eq!(sk512.as_secret_slice(), sk512_again.as_secret_slice());
    let (ct512, ss512) = MlKem512::encaps_derand(&pk512, &message)?;
    let (ct512_again, ss512_again) = MlKem512::encaps_derand(&pk512, &message)?;
    assert_eq!(ct512.as_bytes(), ct512_again.as_bytes());
    assert_eq!(ss512.as_secret_slice(), ss512_again.as_secret_slice());
    assert_eq!(
        MlKem512::decaps(&sk512, &ct512)?.as_secret_slice(),
        ss512.as_secret_slice()
    );

    let (pk768, sk768) = MlKem768::keygen_derand(&d, &z)?;
    let (ct768, ss768) = MlKem768::encaps_derand(&pk768, &message)?;
    assert_eq!(
        MlKem768::decaps(&sk768, &ct768)?.as_secret_slice(),
        ss768.as_secret_slice()
    );

    let (pk1024, sk1024) = MlKem1024::keygen_derand(&d, &z)?;
    let (ct1024, ss1024) = MlKem1024::encaps_derand(&pk1024, &message)?;
    assert_eq!(
        MlKem1024::decaps(&sk1024, &ct1024)?.as_secret_slice(),
        ss1024.as_secret_slice()
    );
    Ok(())
}

// REQ: PQC-ALG-001
#[test]
fn rbg_failures_propagate_as_typed_errors() {
    let error = MlKem768::keygen(&mut FailingRbg).map(|_| ());
    assert_eq!(
        error.err().map(|error| error.code()),
        Some(ErrorCode::EntropyFailure)
    );

    let (pk, dk) = match MlKem768::keygen_derand(&[1_u8; 32], &[2_u8; 32]) {
        Ok(pair) => pair,
        Err(error) => {
            assert_eq!(error.code(), ErrorCode::Internal);
            return;
        }
    };
    let encaps_error = MlKem768::encaps(&pk, &mut FailingRbg).map(|_| ());
    assert_eq!(
        encaps_error.err().map(|error| error.code()),
        Some(ErrorCode::EntropyFailure)
    );
    let message = [3_u8; 32];
    let (ct, valid) = match MlKem768::encaps_derand(&pk, &message) {
        Ok(output) => output,
        Err(error) => {
            assert_eq!(error.code(), ErrorCode::Internal);
            return;
        }
    };
    assert_eq!(
        MlKem768::decaps(&dk, &ct).map(|secret| secret.as_secret_slice().len()),
        Ok(32)
    );
    assert_eq!(valid.as_secret_slice().len(), 32);
}

fn read_z(sk: &SecretBytes<2400>) -> Result<[u8; 32]> {
    let start = sk
        .len()
        .checked_sub(32)
        .ok_or_else(|| Error::internal(0x0A21))?;
    let slice = sk
        .as_secret_slice()
        .get(start..)
        .ok_or_else(|| Error::internal(0x0A22))?;
    slice.try_into().map_err(|_| Error::internal(0x0A23))
}

// REQ: PQC-ALG-001
#[test]
fn tampered_ciphertext_triggers_deterministic_implicit_rejection() -> Result<()> {
    let (pk, dk) = MlKem768::keygen_derand(&[0x44_u8; 32], &[0x55_u8; 32])?;
    let (ct, shared) = MlKem768::encaps_derand(&pk, &[0x66_u8; 32])?;
    let mut tampered_bytes = ct.as_bytes().to_vec();
    if let Some(byte) = tampered_bytes.get_mut(0) {
        *byte ^= 0x80;
    }
    let tampered = MlKem768Ciphertext::from_bytes(&tampered_bytes)?;
    let rejected = MlKem768::decaps(&dk, &tampered)?;
    assert_ne!(rejected.as_secret_slice(), shared.as_secret_slice());

    let z = read_z(&dk)?;
    let mut shake = Shake256::new()?;
    shake.update(&z)?;
    shake.update(tampered.as_bytes())?;
    let mut expected = [0_u8; 32];
    shake.squeeze(&mut expected)?;
    assert_eq!(rejected.as_secret_slice(), expected.as_slice());

    let rejected_again = MlKem768::decaps(&dk, &tampered)?;
    assert_eq!(rejected.as_secret_slice(), rejected_again.as_secret_slice());
    Ok(())
}

// REQ: PQC-ALG-001
#[test]
fn different_messages_produce_distinct_ciphertexts_and_secrets() -> Result<()> {
    let (pk, sk) = MlKem1024::keygen_derand(&[0x71_u8; 32], &[0x72_u8; 32])?;
    let (ct_a, ss_a) = MlKem1024::encaps_derand(&pk, &[0x01_u8; 32])?;
    let (ct_b, ss_b) = MlKem1024::encaps_derand(&pk, &[0x02_u8; 32])?;
    assert_ne!(ct_a.as_bytes(), ct_b.as_bytes());
    assert_ne!(ss_a.as_secret_slice(), ss_b.as_secret_slice());
    assert_eq!(
        MlKem1024::decaps(&sk, &ct_b)?.as_secret_slice(),
        ss_b.as_secret_slice()
    );
    Ok(())
}

// REQ: PQC-ALG-001
#[test]
fn wrappers_accept_keys_constructed_from_encoded_bytes() -> Result<()> {
    let (pk512, _) = MlKem512::keygen_derand(&[0x51_u8; 32], &[0x52_u8; 32])?;
    let key512 = MlKem512EncapsulationKey::from_bytes(pk512.as_bytes())?;
    let (ct, ss) = MlKem512::encaps_derand(&key512, &[0x53_u8; 32])?;
    assert_eq!(ct.as_bytes().len(), 768);
    assert_eq!(ss.as_secret_slice().len(), 32);

    let (pk768, _) = MlKem768::keygen_derand(&[0x61_u8; 32], &[0x62_u8; 32])?;
    let key768 = MlKem768EncapsulationKey::from_bytes(pk768.as_bytes())?;
    assert_eq!(
        MlKem768::encaps_derand(&key768, &[0x63_u8; 32])?
            .0
            .as_bytes()
            .len(),
        1088
    );

    let (pk1024, _) = MlKem1024::keygen_derand(&[0x81_u8; 32], &[0x82_u8; 32])?;
    let key1024 = MlKem1024EncapsulationKey::from_bytes(pk1024.as_bytes())?;
    assert_eq!(
        MlKem1024::encaps_derand(&key1024, &[0x83_u8; 32])?
            .0
            .as_bytes()
            .len(),
        1568
    );
    Ok(())
}

// REQ: PQC-FIPS-005
#[test]
fn pairwise_check_accepts_matching_keys_and_rejects_mismatches() -> Result<()> {
    let mut rbg = CountingRbg::new();
    let (ek512, dk512) = MlKem512::keygen(&mut rbg)?;
    MlKem512::pairwise_check(&ek512, &dk512, &mut rbg)?;
    let (_, other512) = MlKem512::keygen_derand(&[0x11_u8; 32], &[0x12_u8; 32])?;
    assert_eq!(
        MlKem512::pairwise_check(&ek512, &other512, &mut rbg)
            .err()
            .map(|error| error.code()),
        Some(ErrorCode::SelfTestFailed)
    );

    let (ek768, dk768) = MlKem768::keygen(&mut rbg)?;
    MlKem768::pairwise_check(&ek768, &dk768, &mut rbg)?;
    let (_, other768) = MlKem768::keygen_derand(&[0x21_u8; 32], &[0x22_u8; 32])?;
    assert!(MlKem768::pairwise_check(&ek768, &other768, &mut rbg).is_err());

    let (ek1024, dk1024) = MlKem1024::keygen(&mut rbg)?;
    MlKem1024::pairwise_check(&ek1024, &dk1024, &mut rbg)?;
    let (_, other1024) = MlKem1024::keygen_derand(&[0x31_u8; 32], &[0x32_u8; 32])?;
    assert!(MlKem1024::pairwise_check(&ek1024, &other1024, &mut rbg).is_err());
    Ok(())
}
