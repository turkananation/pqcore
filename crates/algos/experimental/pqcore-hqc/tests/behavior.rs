//! Determinism, tamper resistance, and pairwise consistency.

use pqcore_hqc::{Hqc128, Hqc128Ciphertext, Hqc128EncapsulationKey};
use pqcore_types::Result;
use pqcore_types::traits::{Kem, Rbg};

/// Small deterministic generator for tests; not a cryptographic DRBG.
struct TestRbg {
    state: u64,
}

impl TestRbg {
    fn new(seed: u64) -> Self {
        Self { state: seed | 1 }
    }
}

impl Rbg for TestRbg {
    fn fill(&mut self, out: &mut [u8]) -> Result<()> {
        for byte in out.iter_mut() {
            self.state ^= self.state << 13;
            self.state ^= self.state >> 7;
            self.state ^= self.state << 17;
            *byte = u8::try_from((self.state >> 24) & 0xFF).unwrap_or(0);
        }
        Ok(())
    }
}

const SEED: [u8; 32] = [0x11; 32];
const MESSAGE: [u8; 16] = [0x22; 16];
const SALT: [u8; 16] = [0x33; 16];

#[test]
fn keygen_and_encaps_are_deterministic() -> Result<()> {
    let (first_ek, first_dk) = Hqc128::keygen_derand(&SEED)?;
    let (second_ek, second_dk) = Hqc128::keygen_derand(&SEED)?;
    assert_eq!(first_ek, second_ek);
    assert!(first_dk.ct_eq(&second_dk));
    let (first_ct, first_ss) = Hqc128::encaps_derand(&first_ek, &MESSAGE, &SALT)?;
    let (second_ct, second_ss) = Hqc128::encaps_derand(&second_ek, &MESSAGE, &SALT)?;
    assert_eq!(first_ct, second_ct);
    assert!(first_ss.ct_eq(&second_ss));
    let mut other_salt = SALT;
    if let Some(byte) = other_salt.first_mut() {
        *byte ^= 1;
    }
    let (third_ct, _) = Hqc128::encaps_derand(&first_ek, &MESSAGE, &other_salt)?;
    assert_ne!(first_ct, third_ct, "salt does not change the ciphertext");
    Ok(())
}

#[test]
fn tampering_any_component_triggers_implicit_rejection() -> Result<()> {
    let (ek, dk) = Hqc128::keygen_derand(&SEED)?;
    let (ciphertext, shared) = Hqc128::encaps_derand(&ek, &MESSAGE, &SALT)?;
    let original = ciphertext.as_bytes();
    for position in [0_usize, 1, 7, 2208, 2209, 2210, 4420, 4431, 4432] {
        let mut bytes = [0_u8; 4433];
        bytes.copy_from_slice(original);
        if let Some(byte) = bytes.get_mut(position) {
            *byte ^= 0x80;
        }
        let tampered = Hqc128Ciphertext::from_bytes(&bytes)?;
        let first = Hqc128::decaps(&dk, &tampered)?;
        let second = Hqc128::decaps(&dk, &tampered)?;
        assert!(!shared.ct_eq(&first), "tampered byte {position} accepted");
        assert!(first.ct_eq(&second), "rejection is not deterministic");
    }
    Ok(())
}

#[test]
fn tampering_the_encapsulation_key_changes_the_ciphertext() -> Result<()> {
    let (ek, _) = Hqc128::keygen_derand(&SEED)?;
    let mut bytes = [0_u8; 2241];
    bytes.copy_from_slice(ek.as_bytes());
    if let Some(byte) = bytes.get_mut(100) {
        *byte ^= 1;
    }
    let tampered = Hqc128EncapsulationKey::from_bytes(&bytes)?;
    let (original_ct, _) = Hqc128::encaps_derand(&ek, &MESSAGE, &SALT)?;
    let (tampered_ct, _) = Hqc128::encaps_derand(&tampered, &MESSAGE, &SALT)?;
    assert_ne!(original_ct, tampered_ct);
    Ok(())
}

#[test]
fn pairwise_check_accepts_matching_keys_and_rejects_mismatches() -> Result<()> {
    let mut rbg = TestRbg::new(0xC0FF_EE00_1234_5678);
    let (ek, dk) = Hqc128::keygen(&mut rbg)?;
    Hqc128::pairwise_check(&ek, &dk, &mut rbg)?;
    let (other_ek, _) = Hqc128::keygen_derand(&[0x44; 32])?;
    assert!(Hqc128::pairwise_check(&other_ek, &dk, &mut rbg).is_err());
    Ok(())
}
