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

const DETAIL_STATE: u32 = 0x0701;
const DETAIL_INTEGRITY: u32 = 0x0702;
const DETAIL_SEEDED: u32 = 0x0704;
const DETAIL_ENTROPY: u32 = 0x0706;
const DETAIL_LENGTH: u32 = 0x0705;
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
    /// # Errors
    ///
    /// Propagates entropy-source and DRBG errors.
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
        result?;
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
    /// The returned service indicator is `NonApproved` while the ML-KEM-512
    /// registry row remains `draft`. `written` counts the encoded public and
    /// secret keys.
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
