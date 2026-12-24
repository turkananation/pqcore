//! SLH-DSA public API round-trip tests.

use pqcore_slhdsa::{
    PreHash, SlhDsaSha2_128f, SlhDsaSha2_128fSignature, SlhDsaShake128f, SlhDsaShake128fSignature,
};
use pqcore_types::traits::{Rbg, Signature};
use pqcore_types::{ErrorCode, Result};

const XI: [u8; 48] = [0x5A; 48];
const MESSAGE: &[u8] = b"PQCore SLH-DSA API round trip";
const CONTEXT: &[u8] = b"pqcore context";

struct TestRbg(u8);

impl Rbg for TestRbg {
    fn fill(&mut self, out: &mut [u8]) -> Result<()> {
        for byte in out.iter_mut() {
            *byte = self.0;
            self.0 = self.0.wrapping_add(1);
        }
        Ok(())
    }
}

fn status<T>(result: Result<T>) -> core::result::Result<T, ErrorCode> {
    result.map_err(|error| error.code())
}

#[test]
fn deterministic_keygen_is_stable() -> Result<()> {
    let (first_public, first_secret) = SlhDsaSha2_128f::keygen_derand(&XI)?;
    let (second_public, second_secret) = SlhDsaSha2_128f::keygen_derand(&XI)?;
    assert_eq!(first_public.as_bytes(), second_public.as_bytes());
    assert!(first_secret.ct_eq(&second_secret));
    let mut other = XI;
    if let Some(byte) = other.first_mut() {
        *byte ^= 1;
    }
    let (other_public, _) = SlhDsaSha2_128f::keygen_derand(&other)?;
    assert_ne!(first_public.as_bytes(), other_public.as_bytes());
    Ok(())
}

#[test]
fn pure_sign_verify_roundtrip_and_rejection() -> Result<()> {
    let (public, secret) = SlhDsaSha2_128f::keygen_derand(&XI)?;
    let mut signature = SlhDsaSha2_128fSignature::zeroed();
    SlhDsaSha2_128f::sign_deterministic(&secret, MESSAGE, CONTEXT, &mut signature)?;
    SlhDsaSha2_128f::verify(&public, MESSAGE, CONTEXT, &signature)?;

    // Deterministic signing is reproducible.
    let mut again = SlhDsaSha2_128fSignature::zeroed();
    SlhDsaSha2_128f::sign_deterministic(&secret, MESSAGE, CONTEXT, &mut again)?;
    assert_eq!(signature.as_bytes(), again.as_bytes());

    // Hedged signing uses the supplied randomness and still verifies.
    let mut hedged = SlhDsaSha2_128fSignature::zeroed();
    SlhDsaSha2_128f::sign(&secret, MESSAGE, CONTEXT, &[7_u8; 16], &mut hedged)?;
    assert_ne!(signature.as_bytes(), hedged.as_bytes());
    SlhDsaSha2_128f::verify(&public, MESSAGE, CONTEXT, &hedged)?;

    // Wrong message, wrong context, and a tampered signature are rejected.
    assert_eq!(
        status(SlhDsaSha2_128f::verify(
            &public, b"other", CONTEXT, &signature
        )),
        Err(ErrorCode::AuthenticationFailed)
    );
    assert_eq!(
        status(SlhDsaSha2_128f::verify(
            &public, MESSAGE, b"other", &signature
        )),
        Err(ErrorCode::AuthenticationFailed)
    );
    let mut bytes = signature.as_bytes().to_vec();
    if let Some(byte) = bytes.first_mut() {
        *byte ^= 1;
    }
    let tampered = SlhDsaSha2_128fSignature::from_bytes(&bytes)?;
    assert_eq!(
        status(SlhDsaSha2_128f::verify(
            &public, MESSAGE, CONTEXT, &tampered
        )),
        Err(ErrorCode::AuthenticationFailed)
    );
    Ok(())
}

#[test]
fn prehash_sign_verify_roundtrip() -> Result<()> {
    let (public, secret) = SlhDsaSha2_128f::keygen_derand(&XI)?;
    let mut signature = SlhDsaSha2_128fSignature::zeroed();
    SlhDsaSha2_128f::hash_sign_deterministic(
        &secret,
        MESSAGE,
        CONTEXT,
        PreHash::Sha256,
        &mut signature,
    )?;
    SlhDsaSha2_128f::hash_verify(&public, MESSAGE, CONTEXT, PreHash::Sha256, &signature)?;
    assert_eq!(
        status(SlhDsaSha2_128f::hash_verify(
            &public,
            MESSAGE,
            CONTEXT,
            PreHash::Sha384,
            &signature
        )),
        Err(ErrorCode::AuthenticationFailed)
    );
    Ok(())
}

#[test]
fn prehash_strength_enforced_at_hashslhdsa_boundary() -> Result<()> {
    // The strength table matches FIPS 205 Section 10.2.
    assert!(!PreHash::Sha224.is_allowed_for(1));
    assert!(PreHash::Sha256.is_allowed_for(1));
    assert!(!PreHash::Sha256.is_allowed_for(3));
    assert!(PreHash::Sha384.is_allowed_for(3));
    assert!(!PreHash::Sha384.is_allowed_for(5));
    assert!(PreHash::Sha512.is_allowed_for(5));
    assert_eq!(PreHash::from_oid_last(0x04), Some(PreHash::Sha224));
    assert_eq!(PreHash::from_oid_last(0xFF), None);

    // Owner decision (2026-12-24): enforce pre-hash strength at the HashSLH-DSA
    // boundary. Production hash_sign/hash_verify reject weak pre-hash/category
    // combinations; explicit *_allow_weak_prehash variants exist only for NIST
    // ACVP vector conformance.
    let (public, secret) = SlhDsaSha2_128f::keygen_derand(&XI)?;
    let mut signature = SlhDsaSha2_128fSignature::zeroed();
    let err = status(SlhDsaSha2_128f::hash_sign_deterministic(
        &secret,
        MESSAGE,
        CONTEXT,
        PreHash::Sha224,
        &mut signature,
    ));
    assert_eq!(err, Err(ErrorCode::InvalidLength));

    SlhDsaSha2_128f::hash_sign_deterministic_allow_weak_prehash(
        &secret,
        MESSAGE,
        CONTEXT,
        PreHash::Sha224,
        &mut signature,
    )?;
    SlhDsaSha2_128f::hash_verify_allow_weak_prehash(
        &public,
        MESSAGE,
        CONTEXT,
        PreHash::Sha224,
        &signature,
    )?;
    let err = status(SlhDsaSha2_128f::hash_verify(
        &public,
        MESSAGE,
        CONTEXT,
        PreHash::Sha224,
        &signature,
    ));
    assert_eq!(err, Err(ErrorCode::InvalidLength));
    Ok(())
}

#[test]
fn shake_parameter_set_roundtrip() -> Result<()> {
    let (public, secret) = SlhDsaShake128f::keygen_derand(&XI)?;
    let mut signature = SlhDsaShake128fSignature::zeroed();
    SlhDsaShake128f::sign_deterministic(&secret, MESSAGE, CONTEXT, &mut signature)?;
    SlhDsaShake128f::verify(&public, MESSAGE, CONTEXT, &signature)?;
    Ok(())
}

#[test]
fn kind_trait_roundtrip() -> Result<()> {
    let mut rbg = TestRbg(3);
    let (public, secret) = <SlhDsaSha2_128f as Signature>::keygen(&mut rbg)?;
    let mut rbg = TestRbg(9);
    let signature = <SlhDsaSha2_128f as Signature>::sign(&secret, MESSAGE, CONTEXT, &mut rbg)?;
    <SlhDsaSha2_128f as Signature>::verify(&public, MESSAGE, CONTEXT, &signature)?;
    Ok(())
}

#[test]
fn malformed_lengths_and_contexts_are_rejected() -> Result<()> {
    assert_eq!(
        status(SlhDsaSha2_128fSignature::from_bytes(&[0_u8; 7])),
        Err(ErrorCode::InvalidLength)
    );
    let (_, secret) = SlhDsaSha2_128f::keygen_derand(&XI)?;
    let mut signature = SlhDsaSha2_128fSignature::zeroed();
    let long_context = [0_u8; 256];
    assert_eq!(
        status(SlhDsaSha2_128f::sign_deterministic(
            &secret,
            MESSAGE,
            &long_context,
            &mut signature
        )),
        Err(ErrorCode::InvalidArgument)
    );
    Ok(())
}
