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

#[cfg(test)]
extern crate std;

pub mod integrity;
pub mod lifecycle;
pub mod self_test;
pub mod service;

#[cfg(test)]
mod tests;

use pqcore_ct::eq_bytes;
use pqcore_drbg::HmacDrbg;
use pqcore_hash::{Sha3_256, Sha256, Shake128, hmac_sha256};
use pqcore_registry::find;
use pqcore_secret::zeroize_volatile;
use pqcore_types::{Entropy, Error, Result, ServiceIndicator};

use crate::integrity::IntegrityRegion;
use crate::lifecycle::LifecycleState;
pub use crate::service::ServiceOutput;

const DETAIL_STATE: u32 = 0x0701;
const DETAIL_INTEGRITY: u32 = 0x0702;
const DETAIL_SEEDED: u32 = 0x0704;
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

/// The cryptographic module.
pub struct Module {
    state: LifecycleState,
    last_error: Option<Error>,
    drbg: HmacDrbg,
    seeded: bool,
    self_tests_passed: bool,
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
        instance.squeeze(out)?;
        Ok(ServiceOutput::new(
            indicator("SHAKE128"),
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
    /// # Errors
    ///
    /// Rejects a zeroized DRBG and generation failures.
    pub fn random_bytes(&mut self, out: &mut [u8]) -> Result<ServiceOutput> {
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
}
