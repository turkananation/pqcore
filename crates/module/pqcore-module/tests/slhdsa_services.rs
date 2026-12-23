//! SLH-DSA module services and the pre-hash strength policy.

use pqcore_drbg::EntropySource;
use pqcore_hash::Sha256;
use pqcore_module::integrity::SliceIntegrityRegion;
use pqcore_module::{Module, PreHash};
use pqcore_types::{EntropyDeclaration, EntropySourceClass, ErrorCode, Result};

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

fn initialized() -> Result<Module> {
    let image = b"pqcore-module-image";
    let expected = digest(image);
    let mut module = Module::new();
    let mut region = SliceIntegrityRegion::new(image, &expected);
    module.integrity_check(&mut region)?;
    module.run_self_tests()?;
    module.instantiate_drbg(&mut FixedEntropy)?;
    module.declare_entropy_source(EntropyDeclaration::new(EntropySourceClass::OsCsprng, 256)?)?;
    module.finalize()?;
    Ok(module)
}

#[test]
fn slhdsa128f_services_enforce_prehash_strength() -> Result<()> {
    let mut module = initialized()?;
    let mut operational = module.operational()?;

    let (public_key, secret_key, keygen) = operational.slhdsa128f_keygen()?;
    assert_eq!(keygen.written(), 96);
    let (signature, sign) = operational.slhdsa128f_sign(&secret_key, b"message", b"ctx")?;
    assert_eq!(sign.written(), 17088);
    operational.slhdsa128f_verify(&public_key, b"message", b"ctx", &signature)?;

    // SHA-224 has 112-bit collision strength: refused for a 128-bit set.
    let weak_sign =
        operational.slhdsa128f_hash_sign(&secret_key, b"message", b"ctx", PreHash::Sha224);
    assert_eq!(
        weak_sign.err().map(|error| error.code()),
        Some(ErrorCode::InvalidArgument)
    );
    let weak_verify = operational.slhdsa128f_hash_verify(
        &public_key,
        b"message",
        b"ctx",
        PreHash::Sha224,
        &signature,
    );
    assert_eq!(
        weak_verify.err().map(|error| error.code()),
        Some(ErrorCode::InvalidArgument)
    );

    // SHA-256 reaches the 128-bit requirement and round-trips.
    let (hashed, _) =
        operational.slhdsa128f_hash_sign(&secret_key, b"message", b"ctx", PreHash::Sha256)?;
    operational.slhdsa128f_hash_verify(
        &public_key,
        b"message",
        b"ctx",
        PreHash::Sha256,
        &hashed,
    )?;
    Ok(())
}
