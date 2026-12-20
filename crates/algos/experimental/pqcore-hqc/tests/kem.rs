//! KEM behavior tests: roundtrips and implicit rejection on tampered ciphertexts.

use pqcore_hqc::{Hqc128, Hqc128Ciphertext, Hqc192, Hqc256};
use pqcore_secret::SecretBytes;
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

fn roundtrip<M: Kem<SharedSecret = SecretBytes<32>>>(seed: u64) -> Result<()> {
    let mut rbg = TestRbg::new(seed);
    let (ek, dk) = M::keygen(&mut rbg)?;
    let (ciphertext, shared) = M::encaps(&ek, &mut rbg)?;
    let recovered = M::decaps(&dk, &ciphertext)?;
    assert!(shared.ct_eq(&recovered), "roundtrip mismatch");
    Ok(())
}

#[test]
fn all_parameter_sets_roundtrip() -> Result<()> {
    roundtrip::<Hqc128>(0x1234_5678_9ABC_DEF1)?;
    roundtrip::<Hqc192>(0x0FED_CBA9_8765_4321)?;
    roundtrip::<Hqc256>(0xDEAD_BEEF_CAFE_F00D)?;
    Ok(())
}

#[test]
fn tampered_ciphertext_is_implicitly_rejected() -> Result<()> {
    let mut rbg = TestRbg::new(0xA5A5_5A5A_1234_9876);
    let (ek, dk) = Hqc128::keygen(&mut rbg)?;
    let (ciphertext, shared) = Hqc128::encaps(&ek, &mut rbg)?;
    let mut bytes = [0_u8; 4433];
    bytes.copy_from_slice(ciphertext.as_bytes());
    let last = bytes.len().wrapping_sub(1);
    if let Some(byte) = bytes.get_mut(last) {
        *byte ^= 1;
    }
    let tampered = Hqc128Ciphertext::from_bytes(&bytes)?;
    let rejected = Hqc128::decaps(&dk, &tampered)?;
    assert!(
        !shared.ct_eq(&rejected),
        "tampered ciphertext returned the key"
    );
    Ok(())
}
