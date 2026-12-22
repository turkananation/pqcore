//! ML-DSA metadata, pre-hash, and service tests.

use pqcore_mldsa::{MlDsa44, MlDsa65, MlDsa87, PreHash, SignatureBytes};
use pqcore_types::traits::{Rbg, Signature};
use pqcore_types::{ErrorCode, ParameterSet, Result};

#[cfg(not(miri))]
struct ZeroRbg;

#[cfg(not(miri))]
impl Rbg for ZeroRbg {
    fn fill(&mut self, out: &mut [u8]) -> Result<()> {
        out.fill(0);
        Ok(())
    }
}

#[cfg(miri)]
struct FailingRbg;

#[cfg(miri)]
impl Rbg for FailingRbg {
    fn fill(&mut self, _out: &mut [u8]) -> Result<()> {
        Err(pqcore_types::Error::new(ErrorCode::EntropyFailure, 0x0D00))
    }
}

// REQ: PQC-ALG-002
#[test]
fn parameter_metadata_is_asserted() {
    assert_eq!(MlDsa44::ALG_ID.raw(), 4);
    assert_eq!(MlDsa44::PUBLIC_KEY_BYTES, 1312);
    assert_eq!(MlDsa44::SECRET_KEY_BYTES, 2560);
    assert_eq!(MlDsa44::SIGNATURE_BYTES, 2420);
    assert_eq!(MlDsa65::ALG_ID.raw(), 5);
    assert_eq!(MlDsa65::NAME, "ML-DSA-65");
    assert_eq!(MlDsa65::SECURITY_CATEGORY, 3);
    assert_eq!(MlDsa65::PUBLIC_KEY_BYTES, 1952);
    assert_eq!(MlDsa65::SECRET_KEY_BYTES, 4032);
    assert_eq!(<MlDsa65 as Signature>::SIGNATURE_BYTES, 3309);
    assert_eq!(MlDsa87::PUBLIC_KEY_BYTES, 2592);
    assert_eq!(MlDsa87::SECRET_KEY_BYTES, 4896);
    assert_eq!(MlDsa87::SIGNATURE_BYTES, 4627);
    assert_eq!(MlDsa44::default_prehash(), PreHash::Sha256);
    assert_eq!(MlDsa65::default_prehash(), PreHash::Sha384);
    assert_eq!(MlDsa87::default_prehash(), PreHash::Sha512);
}

// REQ: PQC-ALG-002
#[test]
fn prehash_oids_are_distinct_and_sized() {
    assert_eq!(PreHash::ALL.len(), 12);
    let mut seen: Vec<[u8; 11]> = Vec::new();
    for prehash in PreHash::ALL {
        let oid = prehash.oid();
        assert_eq!(
            oid.get(..10),
            Some(&[0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02][..])
        );
        assert!(!seen.contains(&oid));
        seen.push(oid);
        assert!(prehash.digest_bytes() >= 28);
        let mut digest = [0_u8; 64];
        assert!(
            prehash
                .digest(
                    b"abc",
                    digest.get_mut(..prehash.digest_bytes()).unwrap_or_default()
                )
                .is_ok()
        );
    }
}

// REQ: PQC-ALG-002
#[test]
fn keygen_sign_verify_roundtrip() -> Result<()> {
    // The FIPS 204 samplers and rejection loops are far beyond Miri's
    // interpreter budget. Under Miri the test still executes the public
    // error/validation paths and fixed key/signature sizing; the full
    // keygen/sign/verify roundtrip runs on all normal targets.
    #[cfg(miri)]
    {
        assert_eq!(
            <MlDsa44 as Signature>::keygen(&mut FailingRbg)
                .err()
                .map(|error| error.code()),
            Some(ErrorCode::EntropyFailure)
        );
        let secret_key = pqcore_secret::SecretBytes::<2560>::from_array([0_u8; 2560]);
        let mut signature = SignatureBytes::<2420>::zeroed();
        assert_eq!(
            MlDsa44::sign(
                &secret_key,
                b"message",
                &[0_u8; 256],
                &[0_u8; 32],
                &mut signature
            )
            .err()
            .map(|error| error.code()),
            Some(ErrorCode::InvalidArgument)
        );
        Ok(())
    }
    #[cfg(not(miri))]
    {
        let mut rbg = ZeroRbg;
        let (public_key, secret_key) = <MlDsa44 as Signature>::keygen(&mut rbg)?;
        let signature =
            <MlDsa44 as Signature>::sign(&secret_key, b"message", b"context", &mut rbg)?;
        <MlDsa44 as Signature>::verify(&public_key, b"message", b"context", &signature)?;
        assert!(
            <MlDsa44 as Signature>::verify(&public_key, b"other", b"context", &signature).is_err()
        );
        assert!(
            <MlDsa44 as Signature>::verify(&public_key, b"message", b"other", &signature).is_err()
        );
        Ok(())
    }
}

// REQ: PQC-ALG-002
#[test]
fn hashml_dsa_roundtrip_and_context_bound() -> Result<()> {
    #[cfg(miri)]
    {
        let long_context = [0_u8; 256];
        let secret_key = pqcore_secret::SecretBytes::<4032>::from_array([0_u8; 4032]);
        let mut signature = SignatureBytes::<3309>::zeroed();
        for prehash in [PreHash::Sha256, PreHash::Sha3_512, PreHash::Shake256] {
            assert_eq!(
                MlDsa65::hash_sign(
                    &secret_key,
                    b"message",
                    &long_context,
                    prehash,
                    &[0_u8; 32],
                    &mut signature
                )
                .err()
                .map(|error| error.code()),
                Some(ErrorCode::InvalidArgument)
            );
        }
        Ok(())
    }
    #[cfg(not(miri))]
    {
        let (public_key, secret_key) = MlDsa65::keygen_derand(&[9_u8; 32])?;
        for prehash in [PreHash::Sha256, PreHash::Sha3_512, PreHash::Shake256] {
            let mut signature = SignatureBytes::<3309>::zeroed();
            MlDsa65::hash_sign(
                &secret_key,
                b"message",
                b"ctx",
                prehash,
                &[0_u8; 32],
                &mut signature,
            )?;
            MlDsa65::hash_verify(&public_key, b"message", b"ctx", prehash, &signature)?;
            assert!(
                MlDsa65::hash_verify(&public_key, b"other", b"ctx", prehash, &signature).is_err()
            );
        }
        let long_context = [0_u8; 256];
        let mut signature = SignatureBytes::<2420>::zeroed();
        assert_eq!(
            MlDsa44::sign(
                &secret_key_for_44()?,
                b"m",
                &long_context,
                &[0_u8; 32],
                &mut signature
            )
            .err()
            .map(|error| error.code()),
            Some(ErrorCode::InvalidArgument)
        );
        Ok(())
    }
}

#[cfg(not(miri))]
fn secret_key_for_44() -> Result<pqcore_secret::SecretBytes<2560>> {
    Ok(MlDsa44::keygen_derand(&[1_u8; 32])?.1)
}

// REQ: PQC-ALG-002
#[test]
fn external_mu_roundtrip_binds_mu() -> Result<()> {
    #[cfg(miri)]
    {
        assert_eq!(MlDsa87::PUBLIC_KEY_BYTES, 2592);
        assert_eq!(<MlDsa87 as Signature>::SIGNATURE_BYTES, 4627);
        assert_eq!(
            SignatureBytes::<4627>::from_bytes(&[0_u8; 4626])
                .err()
                .map(|error| error.code()),
            Some(ErrorCode::InvalidLength)
        );
        Ok(())
    }
    #[cfg(not(miri))]
    {
        let (public_key, secret_key) = MlDsa87::keygen_derand(&[3_u8; 32])?;
        let mu = [7_u8; 64];
        let mut signature = SignatureBytes::<4627>::zeroed();
        MlDsa87::sign_external_mu(&secret_key, &mu, &[0_u8; 32], &mut signature)?;
        MlDsa87::verify_external_mu(&public_key, &mu, &signature)?;
        assert!(MlDsa87::verify_external_mu(&public_key, &[8_u8; 64], &signature).is_err());
        Ok(())
    }
}
