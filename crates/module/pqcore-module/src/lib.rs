//! The PQCore cryptographic module boundary.
//!
//! This crate owns the FIPS 140-3 lifecycle state machine, the software
//! integrity check, algorithm self-tests, the DRBG, approved-mode gating, and
//! the service indicator (PQC-FIPS-001 through PQC-FIPS-014).
//!
//! It is `no_std` and allocation-free. Services are only reachable through the
//! [`Operational`] typestate view, which can only be obtained from an
//! operational module.
//!
//! Claim boundary: this module is **designed** to be submitted for FIPS 140-3
//! validation. It is not validated, certified, or compliant, and no certificate
//! exists for it.

#![no_std]
#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::unreachable,
    clippy::todo,
    clippy::unimplemented,
    clippy::indexing_slicing
)]

pub mod integrity;
pub mod lifecycle;
pub mod self_test;
pub mod service;

use pqcore_ct::eq_bytes;
use pqcore_drbg::HmacDrbg;
use pqcore_hash::{
    Sha3_224, Sha3_256, Sha3_384, Sha3_512, Sha224, Sha256, Sha384, Sha512, Sha512Trunc224,
    Sha512Trunc256, Shake128, Shake256, hmac_sha256,
};
use pqcore_registry::find;
use pqcore_secret::zeroize_volatile;
use pqcore_types::traits::{Kem, Rbg, Signature};
use pqcore_types::{Entropy, EntropyDeclaration, Error, Result, ServiceIndicator};

use crate::integrity::IntegrityRegion;
use crate::lifecycle::LifecycleState;
pub use crate::service::ServiceOutput;
pub use pqcore_mldsa::{
    MlDsa44, MlDsa44PublicKey, MlDsa44Signature, MlDsa65, MlDsa65PublicKey, MlDsa65Signature,
    MlDsa87, MlDsa87PublicKey, MlDsa87Signature, SignatureBytes,
};
pub use pqcore_mlkem::{
    MlKem512, MlKem512Ciphertext, MlKem512EncapsulationKey, MlKem768, MlKem768Ciphertext,
    MlKem768EncapsulationKey, MlKem1024, MlKem1024Ciphertext, MlKem1024EncapsulationKey,
};
pub use pqcore_secret::SecretBytes;
pub use pqcore_slhdsa::{
    PreHash, SlhDsaSha2_128f, SlhDsaSha2_128fPublicKey, SlhDsaSha2_128fSignature,
    SlhDsaSha2_128sPublicKey, SlhDsaSha2_128sSignature, SlhDsaSha2_192fPublicKey,
    SlhDsaSha2_192fSignature, SlhDsaSha2_192sPublicKey, SlhDsaSha2_192sSignature,
    SlhDsaSha2_256fPublicKey, SlhDsaSha2_256fSignature, SlhDsaSha2_256sPublicKey,
    SlhDsaSha2_256sSignature, SlhDsaShake128fPublicKey, SlhDsaShake128fSignature,
    SlhDsaShake128sPublicKey, SlhDsaShake128sSignature, SlhDsaShake192fPublicKey,
    SlhDsaShake192fSignature, SlhDsaShake192sPublicKey, SlhDsaShake192sSignature,
    SlhDsaShake256fPublicKey, SlhDsaShake256fSignature, SlhDsaShake256sPublicKey,
    SlhDsaShake256sSignature,
};

const DETAIL_STATE: u32 = 0x0701;
const DETAIL_INTEGRITY: u32 = 0x0702;
const DETAIL_SEEDED: u32 = 0x0704;
const DETAIL_ENTROPY: u32 = 0x0706;
const DETAIL_LENGTH: u32 = 0x0705;
const DETAIL_PREHASH: u32 = 0x0707;
const INTEGRITY_BUFFER_BYTES: usize = 1024;
const ENTROPY_BYTES: usize = 32;
const NONCE_BYTES: usize = 16;

fn indicator(algorithm: &str) -> ServiceIndicator {
    match find(algorithm) {
        Some(entry) if entry.is_approved() => ServiceIndicator::Approved,
        _ => ServiceIndicator::NonApproved,
    }
}

fn written_length(len: usize) -> Result<u32> {
    u32::try_from(len).map_err(|_| Error::overflow(DETAIL_LENGTH))
}

fn service_output(algorithm: &str, written: usize) -> Result<ServiceOutput> {
    Ok(ServiceOutput::new(
        indicator(algorithm),
        written_length(written)?,
    ))
}

struct ModuleRbg<'a> {
    drbg: &'a mut HmacDrbg,
}

impl Rbg for ModuleRbg<'_> {
    fn fill(&mut self, out: &mut [u8]) -> Result<()> {
        self.drbg.generate(out, &[])
    }
}

/// The cryptographic module.
pub struct Module {
    state: LifecycleState,
    last_error: Option<Error>,
    drbg: HmacDrbg,
    seeded: bool,
    self_tests_passed: bool,
    entropy_declaration: Option<EntropyDeclaration>,
}

impl Module {
    /// Creates an uninitialized module.
    pub const fn new() -> Self {
        Self {
            state: LifecycleState::Uninitialized,
            last_error: None,
            drbg: HmacDrbg::new(),
            seeded: false,
            self_tests_passed: false,
            entropy_declaration: None,
        }
    }

    /// Returns the runtime lifecycle state.
    pub const fn state(&self) -> LifecycleState {
        self.state
    }

    /// Returns the latched error, if any.
    pub const fn error(&self) -> Option<Error> {
        self.last_error
    }

    /// Runs the software integrity test.
    ///
    /// # Errors
    ///
    /// Rejects out-of-order calls and latches the error state on any read,
    /// hash, or digest mismatch.
    pub fn integrity_check(&mut self, region: &mut impl IntegrityRegion) -> Result<()> {
        if self.state != LifecycleState::Uninitialized {
            return Err(Error::invalid_state(DETAIL_STATE));
        }
        // The integrity algorithm itself is tested before it is trusted.
        if let Err(error) = self_test::integrity_algorithm_self_test() {
            return Err(self.fail(error));
        }
        self.state = LifecycleState::SelfTesting;
        let mut hasher = Sha256::new();
        let mut buffer = [0_u8; INTEGRITY_BUFFER_BYTES];
        loop {
            let read = match region.read(&mut buffer) {
                Ok(read) => read,
                Err(error) => return Err(self.fail(error)),
            };
            if read == 0 {
                break;
            }
            let chunk = match buffer.get(..read) {
                Some(chunk) => chunk,
                None => return Err(self.fail(Error::integrity_failed(DETAIL_INTEGRITY))),
            };
            if let Err(error) = hasher.update(chunk) {
                return Err(self.fail(error));
            }
        }
        let measured = match hasher.digest() {
            Ok(digest) => digest,
            Err(error) => return Err(self.fail(error)),
        };
        if !eq_bytes(&measured, region.expected_digest()) {
            return Err(self.fail(Error::integrity_failed(DETAIL_INTEGRITY)));
        }
        Ok(())
    }

    /// Runs every cryptographic algorithm self-test.
    ///
    /// # Errors
    ///
    /// Rejects out-of-order calls and latches the error state on any CAST
    /// failure.
    pub fn run_self_tests(&mut self) -> Result<()> {
        if self.state != LifecycleState::SelfTesting {
            return Err(Error::invalid_state(DETAIL_STATE));
        }
        match self_test::run() {
            Ok(report) if report.all_passed() => {
                self.self_tests_passed = true;
                Ok(())
            }
            Ok(_) => Err(self.fail(Error::self_test_failed(DETAIL_INTEGRITY))),
            Err(error) => Err(self.fail(error)),
        }
    }

    /// Instantiates the boundary DRBG from a platform entropy source.
    ///
    /// # Errors
    ///
    /// Rejects the uninitialized and error states or entropy failures.
    pub fn instantiate_drbg(&mut self, entropy: &mut impl Entropy) -> Result<()> {
        if self.state != LifecycleState::SelfTesting && self.state != LifecycleState::Operational {
            return Err(Error::invalid_state(DETAIL_STATE));
        }
        let mut seed = [0_u8; ENTROPY_BYTES];
        let mut nonce = [0_u8; NONCE_BYTES];
        let filled = entropy
            .fill(&mut seed)
            .and_then(|()| entropy.fill(&mut nonce));
        let result = match filled {
            Ok(()) => self.drbg.instantiate(&seed, &nonce, b"pqcore-module"),
            Err(error) => Err(error),
        };
        zeroize_volatile(&mut seed);
        zeroize_volatile(&mut nonce);
        match result {
            Ok(()) => {
                self.seeded = true;
                Ok(())
            }
            Err(error) => Err(self.fail(error)),
        }
    }

    /// Completes initialization.
    ///
    /// # Errors
    ///
    /// Requires the self-testing state, passing self-tests, and an
    /// instantiated DRBG.
    pub fn finalize(&mut self) -> Result<()> {
        if self.state != LifecycleState::SelfTesting {
            return Err(Error::invalid_state(DETAIL_STATE));
        }
        if !self.self_tests_passed || !self.seeded {
            return Err(Error::invalid_state(DETAIL_STATE));
        }
        self.state = LifecycleState::Operational;
        Ok(())
    }

    /// Declares the entropy source used to seed the DRBG.
    ///
    /// The declaration is an integrator attestation, not evidence gathered by
    /// the module. Key generation refuses to run without a sufficient
    /// declaration (PQC-FIPS-009).
    ///
    /// # Errors
    ///
    /// Rejects calls in the uninitialized or terminal error state.
    pub fn declare_entropy_source(&mut self, declaration: EntropyDeclaration) -> Result<()> {
        if self.state == LifecycleState::Uninitialized || self.state == LifecycleState::Error {
            return Err(Error::invalid_state(DETAIL_STATE));
        }
        self.entropy_declaration = Some(declaration);
        Ok(())
    }

    /// Returns the declared entropy source, if any.
    pub const fn declared_entropy(&self) -> Option<EntropyDeclaration> {
        self.entropy_declaration
    }

    fn require_entropy_declaration(&self) -> Result<EntropyDeclaration> {
        match self.entropy_declaration {
            Some(declaration) if declaration.is_sufficient_for_keygen() => Ok(declaration),
            Some(_) => Err(Error::invalid_argument(DETAIL_ENTROPY)),
            None => Err(Error::invalid_state(DETAIL_ENTROPY)),
        }
    }

    /// Returns the typestate service view.
    ///
    /// # Errors
    ///
    /// Rejects every state except operational.
    pub fn operational(&mut self) -> Result<Operational<'_>> {
        if !self.state.is_operational() {
            return Err(Error::invalid_state(DETAIL_STATE));
        }
        Ok(Operational { module: self })
    }

    /// Zeroizes DRBG state and requires re-instantiation.
    pub fn zeroize(&mut self) {
        self.drbg.zeroize();
        self.seeded = false;
    }

    /// Installs the platform process-identity probe used by the DRBG.
    ///
    /// The DRBG records the identity at instantiation and fails closed when a
    /// later generate or reseed runs in a different process (for example a
    /// child after `fork`).
    pub fn set_process_probe(&mut self, probe: fn() -> u64) {
        self.drbg.set_process_probe(probe);
    }

    fn fail(&mut self, error: Error) -> Error {
        self.zeroize();
        self.state = LifecycleState::Error;
        self.last_error = Some(error);
        error
    }
}

impl Default for Module {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for Module {
    fn drop(&mut self) {
        self.zeroize();
    }
}

/// Typestate view that can only exist for an operational module.
pub struct Operational<'a> {
    module: &'a mut Module,
}

impl Operational<'_> {
    /// Computes SHA-256.
    ///
    /// # Errors
    ///
    /// Propagates hash internal errors.
    pub fn sha256(&mut self, input: &[u8], out: &mut [u8; 32]) -> Result<ServiceOutput> {
        let mut instance = Sha256::new();
        instance.update(input)?;
        *out = instance.digest()?;
        Ok(ServiceOutput::new(indicator("SHA-256"), 32))
    }

    /// Computes SHA-512.
    ///
    /// # Errors
    ///
    /// Propagates hash internal errors.
    pub fn sha512(&mut self, input: &[u8], out: &mut [u8; 64]) -> Result<ServiceOutput> {
        let mut instance = Sha512::new();
        instance.update(input)?;
        *out = instance.digest()?;
        Ok(ServiceOutput::new(indicator("SHA-512"), 64))
    }

    /// Computes SHA-224.
    ///
    /// # Errors
    ///
    /// Propagates hash internal errors.
    pub fn sha224(&mut self, input: &[u8], out: &mut [u8; 28]) -> Result<ServiceOutput> {
        let mut instance = Sha224::new();
        instance.update(input)?;
        *out = instance.digest()?;
        Ok(ServiceOutput::new(indicator("SHA-224"), 28))
    }

    /// Computes SHA-384.
    ///
    /// # Errors
    ///
    /// Propagates hash internal errors.
    pub fn sha384(&mut self, input: &[u8], out: &mut [u8; 48]) -> Result<ServiceOutput> {
        let mut instance = Sha384::new();
        instance.update(input)?;
        *out = instance.digest()?;
        Ok(ServiceOutput::new(indicator("SHA-384"), 48))
    }

    /// Computes SHA-512/224.
    ///
    /// # Errors
    ///
    /// Propagates hash internal errors.
    pub fn sha512_224(&mut self, input: &[u8], out: &mut [u8; 28]) -> Result<ServiceOutput> {
        let mut instance = Sha512Trunc224::new();
        instance.update(input)?;
        *out = instance.digest()?;
        Ok(ServiceOutput::new(indicator("SHA-512/224"), 28))
    }

    /// Computes SHA-512/256.
    ///
    /// # Errors
    ///
    /// Propagates hash internal errors.
    pub fn sha512_256(&mut self, input: &[u8], out: &mut [u8; 32]) -> Result<ServiceOutput> {
        let mut instance = Sha512Trunc256::new();
        instance.update(input)?;
        *out = instance.digest()?;
        Ok(ServiceOutput::new(indicator("SHA-512/256"), 32))
    }

    /// Computes SHA3-224.
    ///
    /// # Errors
    ///
    /// Propagates hash internal errors.
    pub fn sha3_224(&mut self, input: &[u8], out: &mut [u8; 28]) -> Result<ServiceOutput> {
        let mut instance = Sha3_224::new()?;
        instance.update(input)?;
        *out = instance.digest()?;
        Ok(ServiceOutput::new(indicator("SHA3-224"), 28))
    }

    /// Computes SHA3-384.
    ///
    /// # Errors
    ///
    /// Propagates hash internal errors.
    pub fn sha3_384(&mut self, input: &[u8], out: &mut [u8; 48]) -> Result<ServiceOutput> {
        let mut instance = Sha3_384::new()?;
        instance.update(input)?;
        *out = instance.digest()?;
        Ok(ServiceOutput::new(indicator("SHA3-384"), 48))
    }

    /// Computes SHA3-512.
    ///
    /// # Errors
    ///
    /// Propagates hash internal errors.
    pub fn sha3_512(&mut self, input: &[u8], out: &mut [u8; 64]) -> Result<ServiceOutput> {
        let mut instance = Sha3_512::new()?;
        instance.update(input)?;
        *out = instance.digest()?;
        Ok(ServiceOutput::new(indicator("SHA3-512"), 64))
    }
    /// Computes SHA3-256.
    ///
    /// # Errors
    ///
    /// Propagates hash internal errors.
    pub fn sha3_256(&mut self, input: &[u8], out: &mut [u8; 32]) -> Result<ServiceOutput> {
        let mut instance = Sha3_256::new()?;
        instance.update(input)?;
        *out = instance.digest()?;
        Ok(ServiceOutput::new(indicator("SHA3-256"), 32))
    }

    /// Squeezes SHAKE128 output.
    ///
    /// # Errors
    ///
    /// Propagates hash internal errors.
    pub fn shake128(&mut self, input: &[u8], out: &mut [u8]) -> Result<ServiceOutput> {
        let mut instance = Shake128::new()?;
        instance.update(input)?;
        if let Err(error) = instance.squeeze(out) {
            zeroize_volatile(out);
            return Err(error);
        }
        Ok(ServiceOutput::new(
            indicator("SHAKE128"),
            written_length(out.len())?,
        ))
    }

    /// Squeezes SHAKE256 output.
    ///
    /// # Errors
    ///
    /// Propagates hash internal errors.
    pub fn shake256(&mut self, input: &[u8], out: &mut [u8]) -> Result<ServiceOutput> {
        let mut instance = Shake256::new()?;
        instance.update(input)?;
        if let Err(error) = instance.squeeze(out) {
            zeroize_volatile(out);
            return Err(error);
        }
        Ok(ServiceOutput::new(
            indicator("SHAKE256"),
            written_length(out.len())?,
        ))
    }

    /// Applies Keccak-f\[1600\] to one or more 25-word states in place.
    ///
    /// # Errors
    ///
    /// Returns an overflow error when the byte count cannot be represented.
    pub fn keccak_f1600_permute(&mut self, states: &mut [[u64; 25]]) -> Result<ServiceOutput> {
        for state in states.iter_mut() {
            pqcore_hash::keccak_f1600(state);
        }
        let bytes = states
            .len()
            .checked_mul(200)
            .ok_or(Error::overflow(DETAIL_LENGTH))?;
        Ok(ServiceOutput::new(
            indicator("KECCAK-F1600"),
            written_length(bytes)?,
        ))
    }

    /// Computes HMAC-SHA-256.
    ///
    /// # Errors
    ///
    /// Propagates hash internal errors.
    pub fn hmac_sha256(
        &mut self,
        key: &[u8],
        message: &[u8],
        out: &mut [u8; 32],
    ) -> Result<ServiceOutput> {
        *out = hmac_sha256(key, message)?;
        Ok(ServiceOutput::new(indicator("HMAC-SHA256"), 32))
    }

    /// Generates random bytes from the boundary DRBG.
    ///
    /// On any error `out` is volatile-zeroized.
    ///
    /// # Errors
    ///
    /// Rejects a zeroized DRBG and generation failures.
    pub fn random_bytes(&mut self, out: &mut [u8]) -> Result<ServiceOutput> {
        let result = self.random_bytes_inner(out);
        if result.is_err() {
            zeroize_volatile(out);
        }
        result
    }

    fn random_bytes_inner(&mut self, out: &mut [u8]) -> Result<ServiceOutput> {
        if !self.module.seeded {
            return Err(Error::entropy_failure(DETAIL_SEEDED));
        }
        self.module.drbg.generate(out, &[])?;
        Ok(ServiceOutput::new(
            indicator("HMAC_DRBG-SHA256"),
            written_length(out.len())?,
        ))
    }

    /// Reseeds the boundary DRBG, re-instantiating it after a zeroize.
    ///
    /// A failed reseed latches the terminal error state (as instantiation
    /// does), so the module cannot keep serving with unverified DRBG state.
    ///
    /// # Errors
    ///
    /// Propagates entropy-source and DRBG errors and latches them.
    pub fn reseed(&mut self, entropy: &mut impl Entropy) -> Result<ServiceOutput> {
        if !self.module.seeded {
            self.module.instantiate_drbg(entropy)?;
            return Ok(ServiceOutput::new(indicator("HMAC_DRBG-SHA256"), 0));
        }
        let mut seed = [0_u8; ENTROPY_BYTES];
        let filled = entropy.fill(&mut seed);
        let result = match filled {
            Ok(()) => self.module.drbg.reseed(&seed, &[]),
            Err(error) => Err(error),
        };
        zeroize_volatile(&mut seed);
        if let Err(error) = result {
            return Err(self.module.fail(error));
        }
        Ok(ServiceOutput::new(indicator("HMAC_DRBG-SHA256"), 0))
    }

    /// Runs an on-demand self-test.
    ///
    /// # Errors
    ///
    /// Latches the error state and returns the CAST failure.
    pub fn self_test(&mut self) -> Result<ServiceOutput> {
        match self_test::run() {
            Ok(report) if report.all_passed() => Ok(ServiceOutput::new(
                ServiceIndicator::NonApproved,
                u32::from(report.passed()),
            )),
            Ok(_) => Err(self.module.fail(Error::self_test_failed(DETAIL_INTEGRITY))),
            Err(error) => Err(self.module.fail(error)),
        }
    }

    /// Zeroizes DRBG state.
    ///
    /// # Errors
    ///
    /// This cannot fail; the result is typed for a uniform service interface.
    pub fn zeroize(&mut self) -> Result<ServiceOutput> {
        self.module.zeroize();
        Ok(ServiceOutput::new(ServiceIndicator::NonApproved, 0))
    }

    fn require_seeded(&self) -> Result<()> {
        if self.module.seeded {
            Ok(())
        } else {
            Err(Error::entropy_failure(DETAIL_SEEDED))
        }
    }

    /// Generates an ML-KEM-512 key pair from the boundary DRBG.
    ///
    /// The returned service indicator reflects the ML-KEM-512 registry row
    /// (`Approved` with committed evidence). `written` counts the encoded
    /// public and secret keys.
    ///
    /// # Errors
    ///
    /// Rejects an unseeded DRBG or propagates internal failures.
    pub fn mlkem512_keygen(
        &mut self,
    ) -> Result<(MlKem512EncapsulationKey, SecretBytes<1632>, ServiceOutput)> {
        self.require_seeded()?;
        self.module.require_entropy_declaration()?;
        let (encapsulation_key, decapsulation_key) = {
            let mut rbg = ModuleRbg {
                drbg: &mut self.module.drbg,
            };
            MlKem512::keygen(&mut rbg)?
        };
        if let Err(error) = {
            let mut rbg = ModuleRbg {
                drbg: &mut self.module.drbg,
            };
            MlKem512::pairwise_check(&encapsulation_key, &decapsulation_key, &mut rbg)
        } {
            return Err(self.module.fail(error));
        }
        Ok((
            encapsulation_key,
            decapsulation_key,
            service_output("ML-KEM-512", 2432)?,
        ))
    }

    /// Encapsulates an ML-KEM-512 shared secret using the boundary DRBG.
    ///
    /// `written` counts the ciphertext and shared secret.
    ///
    /// # Errors
    ///
    /// Rejects an unseeded DRBG, malformed keys, or internal failures.
    pub fn mlkem512_encaps(
        &mut self,
        encapsulation_key: &MlKem512EncapsulationKey,
    ) -> Result<(MlKem512Ciphertext, SecretBytes<32>, ServiceOutput)> {
        self.require_seeded()?;
        let mut rbg = ModuleRbg {
            drbg: &mut self.module.drbg,
        };
        let (ciphertext, shared_secret) = MlKem512::encaps(encapsulation_key, &mut rbg)?;
        Ok((
            ciphertext,
            shared_secret,
            service_output("ML-KEM-512", 800)?,
        ))
    }

    /// Decapsulates an ML-KEM-512 ciphertext with implicit rejection.
    ///
    /// # Errors
    ///
    /// Rejects malformed decapsulation keys or propagates internal failures.
    pub fn mlkem512_decaps(
        &mut self,
        decapsulation_key: &SecretBytes<1632>,
        ciphertext: &MlKem512Ciphertext,
    ) -> Result<(SecretBytes<32>, ServiceOutput)> {
        let shared_secret = MlKem512::decaps(decapsulation_key, ciphertext)?;
        Ok((shared_secret, service_output("ML-KEM-512", 32)?))
    }

    /// Generates an ML-KEM-768 key pair from the boundary DRBG.
    ///
    /// # Errors
    ///
    /// Rejects an unseeded DRBG or propagates internal failures.
    pub fn mlkem768_keygen(
        &mut self,
    ) -> Result<(MlKem768EncapsulationKey, SecretBytes<2400>, ServiceOutput)> {
        self.require_seeded()?;
        self.module.require_entropy_declaration()?;
        let (encapsulation_key, decapsulation_key) = {
            let mut rbg = ModuleRbg {
                drbg: &mut self.module.drbg,
            };
            MlKem768::keygen(&mut rbg)?
        };
        if let Err(error) = {
            let mut rbg = ModuleRbg {
                drbg: &mut self.module.drbg,
            };
            MlKem768::pairwise_check(&encapsulation_key, &decapsulation_key, &mut rbg)
        } {
            return Err(self.module.fail(error));
        }
        Ok((
            encapsulation_key,
            decapsulation_key,
            service_output("ML-KEM-768", 3584)?,
        ))
    }

    /// Encapsulates an ML-KEM-768 shared secret using the boundary DRBG.
    ///
    /// # Errors
    ///
    /// Rejects an unseeded DRBG, malformed keys, or internal failures.
    pub fn mlkem768_encaps(
        &mut self,
        encapsulation_key: &MlKem768EncapsulationKey,
    ) -> Result<(MlKem768Ciphertext, SecretBytes<32>, ServiceOutput)> {
        self.require_seeded()?;
        let mut rbg = ModuleRbg {
            drbg: &mut self.module.drbg,
        };
        let (ciphertext, shared_secret) = MlKem768::encaps(encapsulation_key, &mut rbg)?;
        Ok((
            ciphertext,
            shared_secret,
            service_output("ML-KEM-768", 1120)?,
        ))
    }

    /// Decapsulates an ML-KEM-768 ciphertext with implicit rejection.
    ///
    /// # Errors
    ///
    /// Rejects malformed decapsulation keys or propagates internal failures.
    pub fn mlkem768_decaps(
        &mut self,
        decapsulation_key: &SecretBytes<2400>,
        ciphertext: &MlKem768Ciphertext,
    ) -> Result<(SecretBytes<32>, ServiceOutput)> {
        let shared_secret = MlKem768::decaps(decapsulation_key, ciphertext)?;
        Ok((shared_secret, service_output("ML-KEM-768", 32)?))
    }

    /// Generates an ML-KEM-1024 key pair from the boundary DRBG.
    ///
    /// # Errors
    ///
    /// Rejects an unseeded DRBG or propagates internal failures.
    pub fn mlkem1024_keygen(
        &mut self,
    ) -> Result<(MlKem1024EncapsulationKey, SecretBytes<3168>, ServiceOutput)> {
        self.require_seeded()?;
        self.module.require_entropy_declaration()?;
        let (encapsulation_key, decapsulation_key) = {
            let mut rbg = ModuleRbg {
                drbg: &mut self.module.drbg,
            };
            MlKem1024::keygen(&mut rbg)?
        };
        if let Err(error) = {
            let mut rbg = ModuleRbg {
                drbg: &mut self.module.drbg,
            };
            MlKem1024::pairwise_check(&encapsulation_key, &decapsulation_key, &mut rbg)
        } {
            return Err(self.module.fail(error));
        }
        Ok((
            encapsulation_key,
            decapsulation_key,
            service_output("ML-KEM-1024", 4736)?,
        ))
    }

    /// Encapsulates an ML-KEM-1024 shared secret using the boundary DRBG.
    ///
    /// # Errors
    ///
    /// Rejects an unseeded DRBG, malformed keys, or internal failures.
    pub fn mlkem1024_encaps(
        &mut self,
        encapsulation_key: &MlKem1024EncapsulationKey,
    ) -> Result<(MlKem1024Ciphertext, SecretBytes<32>, ServiceOutput)> {
        self.require_seeded()?;
        let mut rbg = ModuleRbg {
            drbg: &mut self.module.drbg,
        };
        let (ciphertext, shared_secret) = MlKem1024::encaps(encapsulation_key, &mut rbg)?;
        Ok((
            ciphertext,
            shared_secret,
            service_output("ML-KEM-1024", 1600)?,
        ))
    }

    /// Decapsulates an ML-KEM-1024 ciphertext with implicit rejection.
    ///
    /// # Errors
    ///
    /// Rejects malformed decapsulation keys or propagates internal failures.
    pub fn mlkem1024_decaps(
        &mut self,
        decapsulation_key: &SecretBytes<3168>,
        ciphertext: &MlKem1024Ciphertext,
    ) -> Result<(SecretBytes<32>, ServiceOutput)> {
        let shared_secret = MlKem1024::decaps(decapsulation_key, ciphertext)?;
        Ok((shared_secret, service_output("ML-KEM-1024", 32)?))
    }
    /// Generates an ML-DSA-44 key pair from the boundary DRBG and runs a
    /// pairwise consistency test.
    ///
    /// # Errors
    ///
    /// Rejects an unseeded DRBG or a missing entropy declaration, and latches
    /// `Error` on a pairwise consistency failure.
    pub fn mldsa44_keygen(
        &mut self,
    ) -> Result<(MlDsa44PublicKey, SecretBytes<2560>, ServiceOutput)> {
        self.require_seeded()?;
        self.module.require_entropy_declaration()?;
        let (public_key, secret_key) = {
            let mut rbg = ModuleRbg {
                drbg: &mut self.module.drbg,
            };
            <MlDsa44 as Signature>::keygen(&mut rbg)?
        };
        if let Err(error) = mldsa44_pairwise(&public_key, &secret_key) {
            return Err(self.module.fail(error));
        }
        Ok((public_key, secret_key, service_output("ML-DSA-44", 3872)?))
    }

    /// Signs with ML-DSA-44 using the boundary DRBG for the hedged nonce.
    ///
    /// # Errors
    ///
    /// Rejects an unseeded DRBG or malformed inputs.
    pub fn mldsa44_sign(
        &mut self,
        secret_key: &SecretBytes<2560>,
        message: &[u8],
        context: &[u8],
    ) -> Result<(MlDsa44Signature, ServiceOutput)> {
        self.require_seeded()?;
        let signature = {
            let mut rbg = ModuleRbg {
                drbg: &mut self.module.drbg,
            };
            <MlDsa44 as Signature>::sign(secret_key, message, context, &mut rbg)?
        };
        Ok((signature, service_output("ML-DSA-44", 2420)?))
    }

    /// Verifies an ML-DSA-44 signature.
    ///
    /// # Errors
    ///
    /// Returns an authentication failure for an invalid signature.
    pub fn mldsa44_verify(
        &mut self,
        public_key: &MlDsa44PublicKey,
        message: &[u8],
        context: &[u8],
        signature: &MlDsa44Signature,
    ) -> Result<ServiceOutput> {
        <MlDsa44 as Signature>::verify(public_key, message, context, signature)?;
        Ok(ServiceOutput::new(indicator("ML-DSA-44"), 0))
    }

    /// Generates an ML-DSA-65 key pair and runs a pairwise consistency test.
    ///
    /// # Errors
    ///
    /// Rejects an unseeded DRBG or a missing entropy declaration, and latches
    /// `Error` on a pairwise consistency failure.
    pub fn mldsa65_keygen(
        &mut self,
    ) -> Result<(MlDsa65PublicKey, SecretBytes<4032>, ServiceOutput)> {
        self.require_seeded()?;
        self.module.require_entropy_declaration()?;
        let (public_key, secret_key) = {
            let mut rbg = ModuleRbg {
                drbg: &mut self.module.drbg,
            };
            <MlDsa65 as Signature>::keygen(&mut rbg)?
        };
        if let Err(error) = mldsa65_pairwise(&public_key, &secret_key) {
            return Err(self.module.fail(error));
        }
        Ok((public_key, secret_key, service_output("ML-DSA-65", 5984)?))
    }

    /// Signs with ML-DSA-65 using the boundary DRBG for the hedged nonce.
    ///
    /// # Errors
    ///
    /// Rejects an unseeded DRBG or malformed inputs.
    pub fn mldsa65_sign(
        &mut self,
        secret_key: &SecretBytes<4032>,
        message: &[u8],
        context: &[u8],
    ) -> Result<(MlDsa65Signature, ServiceOutput)> {
        self.require_seeded()?;
        let signature = {
            let mut rbg = ModuleRbg {
                drbg: &mut self.module.drbg,
            };
            <MlDsa65 as Signature>::sign(secret_key, message, context, &mut rbg)?
        };
        Ok((signature, service_output("ML-DSA-65", 3309)?))
    }

    /// Verifies an ML-DSA-65 signature.
    ///
    /// # Errors
    ///
    /// Returns an authentication failure for an invalid signature.
    pub fn mldsa65_verify(
        &mut self,
        public_key: &MlDsa65PublicKey,
        message: &[u8],
        context: &[u8],
        signature: &MlDsa65Signature,
    ) -> Result<ServiceOutput> {
        <MlDsa65 as Signature>::verify(public_key, message, context, signature)?;
        Ok(ServiceOutput::new(indicator("ML-DSA-65"), 0))
    }

    /// Generates an ML-DSA-87 key pair and runs a pairwise consistency test.
    ///
    /// # Errors
    ///
    /// Rejects an unseeded DRBG or a missing entropy declaration, and latches
    /// `Error` on a pairwise consistency failure.
    pub fn mldsa87_keygen(
        &mut self,
    ) -> Result<(MlDsa87PublicKey, SecretBytes<4896>, ServiceOutput)> {
        self.require_seeded()?;
        self.module.require_entropy_declaration()?;
        let (public_key, secret_key) = {
            let mut rbg = ModuleRbg {
                drbg: &mut self.module.drbg,
            };
            <MlDsa87 as Signature>::keygen(&mut rbg)?
        };
        if let Err(error) = mldsa87_pairwise(&public_key, &secret_key) {
            return Err(self.module.fail(error));
        }
        Ok((public_key, secret_key, service_output("ML-DSA-87", 7488)?))
    }

    /// Signs with ML-DSA-87 using the boundary DRBG for the hedged nonce.
    ///
    /// # Errors
    ///
    /// Rejects an unseeded DRBG or malformed inputs.
    pub fn mldsa87_sign(
        &mut self,
        secret_key: &SecretBytes<4896>,
        message: &[u8],
        context: &[u8],
    ) -> Result<(MlDsa87Signature, ServiceOutput)> {
        self.require_seeded()?;
        let signature = {
            let mut rbg = ModuleRbg {
                drbg: &mut self.module.drbg,
            };
            <MlDsa87 as Signature>::sign(secret_key, message, context, &mut rbg)?
        };
        Ok((signature, service_output("ML-DSA-87", 4627)?))
    }

    /// Verifies an ML-DSA-87 signature.
    ///
    /// # Errors
    ///
    /// Returns an authentication failure for an invalid signature.
    pub fn mldsa87_verify(
        &mut self,
        public_key: &MlDsa87PublicKey,
        message: &[u8],
        context: &[u8],
        signature: &MlDsa87Signature,
    ) -> Result<ServiceOutput> {
        <MlDsa87 as Signature>::verify(public_key, message, context, signature)?;
        Ok(ServiceOutput::new(indicator("ML-DSA-87"), 0))
    }

    /// Signs a pre-hashed message with SLH-DSA-SHA2-128f.
    ///
    /// # Errors
    ///
    /// Rejects an unseeded DRBG, a pre-hash weaker than the parameter set
    /// (FIPS 205 Section 10.2), or malformed inputs.
    pub fn slhdsa128f_hash_sign(
        &mut self,
        secret_key: &SecretBytes<64>,
        message: &[u8],
        context: &[u8],
        prehash: PreHash,
    ) -> Result<(SlhDsaSha2_128fSignature, ServiceOutput)> {
        require_prehash::<SlhDsaSha2_128f>(prehash)?;
        self.require_seeded()?;
        let mut opt_rand = [0_u8; 16];
        let mut signature = SlhDsaSha2_128fSignature::zeroed();
        let result = {
            let mut rbg = ModuleRbg {
                drbg: &mut self.module.drbg,
            };
            rbg.fill(&mut opt_rand).and_then(|()| {
                SlhDsaSha2_128f::hash_sign(
                    secret_key,
                    message,
                    context,
                    prehash,
                    &opt_rand,
                    &mut signature,
                )
            })
        };
        zeroize_volatile(&mut opt_rand);
        result?;
        Ok((signature, service_output("SLH-DSA-SHA2-128f", 17088)?))
    }

    /// Verifies a pre-hashed SLH-DSA-SHA2-128f signature.
    ///
    /// # Errors
    ///
    /// Rejects a pre-hash weaker than the parameter set or an invalid
    /// signature.
    pub fn slhdsa128f_hash_verify(
        &mut self,
        public_key: &SlhDsaSha2_128fPublicKey,
        message: &[u8],
        context: &[u8],
        prehash: PreHash,
        signature: &SlhDsaSha2_128fSignature,
    ) -> Result<ServiceOutput> {
        require_prehash::<SlhDsaSha2_128f>(prehash)?;
        SlhDsaSha2_128f::hash_verify(public_key, message, context, prehash, signature)?;
        Ok(ServiceOutput::new(indicator("SLH-DSA-SHA2-128f"), 0))
    }
}

/// Enforces the FIPS 205 Section 10.2 pre-hash strength rule.
///
/// The raw algorithm API stays permissive because the checked-in NIST ACVP
/// corpus deliberately pairs weak pre-hashes with stronger parameter sets;
/// the module boundary is where the rule is applied.
fn require_prehash<P: pqcore_types::ParameterSet>(prehash: PreHash) -> Result<()> {
    if prehash.is_allowed_for(P::SECURITY_CATEGORY) {
        Ok(())
    } else {
        Err(Error::invalid_argument(DETAIL_PREHASH))
    }
}

const PAIRWISE_MESSAGE: &[u8] = b"pqcore pairwise consistency";

fn mldsa44_pairwise(public_key: &MlDsa44PublicKey, secret_key: &SecretBytes<2560>) -> Result<()> {
    let mut signature = SignatureBytes::<2420>::zeroed();
    MlDsa44::sign_internal(secret_key, PAIRWISE_MESSAGE, &[0_u8; 32], &mut signature)?;
    MlDsa44::verify_internal(public_key, PAIRWISE_MESSAGE, &signature)
}

fn mldsa65_pairwise(public_key: &MlDsa65PublicKey, secret_key: &SecretBytes<4032>) -> Result<()> {
    let mut signature = SignatureBytes::<3309>::zeroed();
    MlDsa65::sign_internal(secret_key, PAIRWISE_MESSAGE, &[0_u8; 32], &mut signature)?;
    MlDsa65::verify_internal(public_key, PAIRWISE_MESSAGE, &signature)
}

fn mldsa87_pairwise(public_key: &MlDsa87PublicKey, secret_key: &SecretBytes<4896>) -> Result<()> {
    let mut signature = SignatureBytes::<4627>::zeroed();
    MlDsa87::sign_internal(secret_key, PAIRWISE_MESSAGE, &[0_u8; 32], &mut signature)?;
    MlDsa87::verify_internal(public_key, PAIRWISE_MESSAGE, &signature)
}

/// Deterministic zero RBG used only for pairwise consistency checks.
struct ZeroRbg;

impl Rbg for ZeroRbg {
    fn fill(&mut self, out: &mut [u8]) -> Result<()> {
        for byte in out.iter_mut() {
            *byte = 0;
        }
        Ok(())
    }
}

fn slhdsa_pairwise<P: Signature>(
    public_key: &P::PublicKey,
    secret_key: &P::SecretKey,
) -> Result<()> {
    let mut rbg = ZeroRbg;
    let signature = P::sign(secret_key, PAIRWISE_MESSAGE, &[], &mut rbg)?;
    P::verify(public_key, PAIRWISE_MESSAGE, &[], &signature)
}

fn slhdsa_keygen<P: Signature>(module: &mut Module) -> Result<(P::PublicKey, P::SecretKey)> {
    module.require_entropy_declaration()?;
    let (public_key, secret_key) = {
        let mut rbg = ModuleRbg {
            drbg: &mut module.drbg,
        };
        P::keygen(&mut rbg)?
    };
    slhdsa_pairwise::<P>(&public_key, &secret_key)?;
    Ok((public_key, secret_key))
}

fn slhdsa_sign<P: Signature>(
    module: &mut Module,
    secret_key: &P::SecretKey,
    message: &[u8],
    context: &[u8],
) -> Result<P::Signature> {
    let mut rbg = ModuleRbg {
        drbg: &mut module.drbg,
    };
    P::sign(secret_key, message, context, &mut rbg)
}

macro_rules! slhdsa_set {
    (
        $keygen:ident,
        $sign:ident,
        $verify:ident,
        $set:ty,
        $pk_ty:ty,
        $sk_ty:ty,
        $sig_ty:ty,
        $label:literal,
        $keygen_bytes:literal,
        $signature_bytes:literal
    ) => {
        impl Operational<'_> {
            #[doc = concat!("Generates an ", $label, " key pair and runs a pairwise consistency test.")]
            ///
            /// # Errors
            ///
            /// Rejects an unseeded DRBG or a missing entropy declaration, and
            /// latches `Error` on a pairwise consistency failure.
            pub fn $keygen(&mut self) -> Result<($pk_ty, $sk_ty, ServiceOutput)> {
                self.require_seeded()?;
                match slhdsa_keygen::<$set>(self.module) {
                    Ok((public_key, secret_key)) => Ok((
                        public_key,
                        secret_key,
                        service_output($label, $keygen_bytes)?,
                    )),
                    Err(error) => Err(self.module.fail(error)),
                }
            }

            #[doc = concat!("Signs with ", $label, " using the boundary DRBG for `opt_rand`.")]
            ///
            /// # Errors
            ///
            /// Rejects an unseeded DRBG or malformed inputs.
            pub fn $sign(
                &mut self,
                secret_key: &$sk_ty,
                message: &[u8],
                context: &[u8],
            ) -> Result<($sig_ty, ServiceOutput)> {
                self.require_seeded()?;
                let signature = slhdsa_sign::<$set>(self.module, secret_key, message, context)?;
                Ok((signature, service_output($label, $signature_bytes)?))
            }

            #[doc = concat!("Verifies a ", $label, " signature.")]
            ///
            /// # Errors
            ///
            /// Returns an authentication failure for an invalid signature.
            pub fn $verify(
                &mut self,
                public_key: &$pk_ty,
                message: &[u8],
                context: &[u8],
                signature: &$sig_ty,
            ) -> Result<ServiceOutput> {
                <$set as Signature>::verify(public_key, message, context, signature)?;
                Ok(ServiceOutput::new(indicator($label), 0))
            }
        }
    };
}

slhdsa_set!(
    slhdsa128s_keygen,
    slhdsa128s_sign,
    slhdsa128s_verify,
    pqcore_slhdsa::SlhDsaSha2_128s,
    pqcore_slhdsa::SlhDsaSha2_128sPublicKey,
    SecretBytes<64>,
    pqcore_slhdsa::SlhDsaSha2_128sSignature,
    "SLH-DSA-SHA2-128s",
    96,
    7856
);
slhdsa_set!(
    slhdsa128f_keygen,
    slhdsa128f_sign,
    slhdsa128f_verify,
    pqcore_slhdsa::SlhDsaSha2_128f,
    pqcore_slhdsa::SlhDsaSha2_128fPublicKey,
    SecretBytes<64>,
    pqcore_slhdsa::SlhDsaSha2_128fSignature,
    "SLH-DSA-SHA2-128f",
    96,
    17088
);
slhdsa_set!(
    slhdsa192s_keygen,
    slhdsa192s_sign,
    slhdsa192s_verify,
    pqcore_slhdsa::SlhDsaSha2_192s,
    pqcore_slhdsa::SlhDsaSha2_192sPublicKey,
    SecretBytes<96>,
    pqcore_slhdsa::SlhDsaSha2_192sSignature,
    "SLH-DSA-SHA2-192s",
    144,
    16224
);
slhdsa_set!(
    slhdsa192f_keygen,
    slhdsa192f_sign,
    slhdsa192f_verify,
    pqcore_slhdsa::SlhDsaSha2_192f,
    pqcore_slhdsa::SlhDsaSha2_192fPublicKey,
    SecretBytes<96>,
    pqcore_slhdsa::SlhDsaSha2_192fSignature,
    "SLH-DSA-SHA2-192f",
    144,
    35664
);
slhdsa_set!(
    slhdsa256s_keygen,
    slhdsa256s_sign,
    slhdsa256s_verify,
    pqcore_slhdsa::SlhDsaSha2_256s,
    pqcore_slhdsa::SlhDsaSha2_256sPublicKey,
    SecretBytes<128>,
    pqcore_slhdsa::SlhDsaSha2_256sSignature,
    "SLH-DSA-SHA2-256s",
    192,
    29792
);
slhdsa_set!(
    slhdsa256f_keygen,
    slhdsa256f_sign,
    slhdsa256f_verify,
    pqcore_slhdsa::SlhDsaSha2_256f,
    pqcore_slhdsa::SlhDsaSha2_256fPublicKey,
    SecretBytes<128>,
    pqcore_slhdsa::SlhDsaSha2_256fSignature,
    "SLH-DSA-SHA2-256f",
    192,
    49856
);
slhdsa_set!(
    slhdsa_shake128s_keygen,
    slhdsa_shake128s_sign,
    slhdsa_shake128s_verify,
    pqcore_slhdsa::SlhDsaShake128s,
    pqcore_slhdsa::SlhDsaShake128sPublicKey,
    SecretBytes<64>,
    pqcore_slhdsa::SlhDsaShake128sSignature,
    "SLH-DSA-SHAKE-128s",
    96,
    7856
);
slhdsa_set!(
    slhdsa_shake128f_keygen,
    slhdsa_shake128f_sign,
    slhdsa_shake128f_verify,
    pqcore_slhdsa::SlhDsaShake128f,
    pqcore_slhdsa::SlhDsaShake128fPublicKey,
    SecretBytes<64>,
    pqcore_slhdsa::SlhDsaShake128fSignature,
    "SLH-DSA-SHAKE-128f",
    96,
    17088
);
slhdsa_set!(
    slhdsa_shake192s_keygen,
    slhdsa_shake192s_sign,
    slhdsa_shake192s_verify,
    pqcore_slhdsa::SlhDsaShake192s,
    pqcore_slhdsa::SlhDsaShake192sPublicKey,
    SecretBytes<96>,
    pqcore_slhdsa::SlhDsaShake192sSignature,
    "SLH-DSA-SHAKE-192s",
    144,
    16224
);
slhdsa_set!(
    slhdsa_shake192f_keygen,
    slhdsa_shake192f_sign,
    slhdsa_shake192f_verify,
    pqcore_slhdsa::SlhDsaShake192f,
    pqcore_slhdsa::SlhDsaShake192fPublicKey,
    SecretBytes<96>,
    pqcore_slhdsa::SlhDsaShake192fSignature,
    "SLH-DSA-SHAKE-192f",
    144,
    35664
);
slhdsa_set!(
    slhdsa_shake256s_keygen,
    slhdsa_shake256s_sign,
    slhdsa_shake256s_verify,
    pqcore_slhdsa::SlhDsaShake256s,
    pqcore_slhdsa::SlhDsaShake256sPublicKey,
    SecretBytes<128>,
    pqcore_slhdsa::SlhDsaShake256sSignature,
    "SLH-DSA-SHAKE-256s",
    192,
    29792
);
slhdsa_set!(
    slhdsa_shake256f_keygen,
    slhdsa_shake256f_sign,
    slhdsa_shake256f_verify,
    pqcore_slhdsa::SlhDsaShake256f,
    pqcore_slhdsa::SlhDsaShake256fPublicKey,
    SecretBytes<128>,
    pqcore_slhdsa::SlhDsaShake256fSignature,
    "SLH-DSA-SHAKE-256f",
    192,
    49856
);
