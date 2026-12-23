//! SP 800-90A HMAC_DRBG with SHA-256, and the entropy-source contract.
//!
//! The implementation follows the HMAC_DRBG instantiate, reseed, generate,
//! and update procedures. Parameter limits (entropy at least 32 bytes, nonce
//! at least 16 bytes, seed material at most 128 bytes, at most 65536 output
//! bytes per request) are documented implementation bounds, not claims about
//! every allowed SP 800-90A configuration.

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

use pqcore_hash::hmac_sha256;
use pqcore_secret::{SecretBytes, zeroize_volatile};
use pqcore_types::error::{Error, Result};
use pqcore_types::traits::Rbg;

/// Required entropy length in bytes for a 256-bit security strength.
pub const ENTROPY_BYTES: usize = 32;
/// Minimum nonce length in bytes.
pub const NONCE_BYTES: usize = 16;
/// Maximum seed-material length accepted by one instantiate or reseed call.
pub const MAX_SEED_BYTES: usize = 128;
/// Maximum output bytes per generate call.
pub const MAX_REQUEST_BYTES: usize = 65_536;
/// Maximum number of generate calls before a reseed is required.
pub const MAX_REQUESTS: u32 = u32::MAX;

const HASH_BYTES: usize = 32;
const MAX_HMAC_INPUT: usize = HASH_BYTES + 1 + MAX_SEED_BYTES;

const DETAIL_ENTROPY: u32 = 0x0501;
const DETAIL_SEED: u32 = 0x0502;
const DETAIL_REQUEST: u32 = 0x0503;
const DETAIL_STATE: u32 = 0x0504;
const DETAIL_RESEED: u32 = 0x0505;
const DETAIL_PROCESS: u32 = 0x0506;

pub use pqcore_types::traits::Entropy as EntropySource;

fn concat(parts: &[&[u8]], out: &mut [u8]) -> Result<usize> {
    let mut length = 0_usize;
    for part in parts {
        let end = length
            .checked_add(part.len())
            .ok_or(Error::overflow(DETAIL_SEED))?;
        let target = out
            .get_mut(length..end)
            .ok_or(Error::invalid_length(DETAIL_SEED))?;
        target.copy_from_slice(part);
        length = end;
    }
    Ok(length)
}

fn hmac_into(key: &[u8], parts: &[&[u8]], out: &mut SecretBytes<HASH_BYTES>) -> Result<()> {
    let mut input = [0_u8; MAX_HMAC_INPUT];
    let length = match concat(parts, &mut input) {
        Ok(length) => length,
        Err(error) => {
            zeroize_volatile(&mut input);
            return Err(error);
        }
    };
    let message = match input.get(..length) {
        Some(message) => message,
        None => {
            zeroize_volatile(&mut input);
            return Err(Error::invalid_length(DETAIL_SEED));
        }
    };
    let result = hmac_sha256(key, message);
    zeroize_volatile(&mut input);
    let mut tag = result?;
    for (destination, source) in out.as_mut_secret_slice().iter_mut().zip(tag.iter()) {
        *destination = *source;
    }
    zeroize_volatile(&mut tag);
    Ok(())
}

/// HMAC_DRBG instantiated with SHA-256.
pub struct HmacDrbg {
    key: SecretBytes<HASH_BYTES>,
    value: SecretBytes<HASH_BYTES>,
    requests: u32,
    initialized: bool,
    process: u64,
    probe: Option<fn() -> u64>,
}

impl HmacDrbg {
    /// Creates an uninitialized generator.
    pub const fn new() -> Self {
        Self {
            key: SecretBytes::zeroed(),
            value: SecretBytes::zeroed(),
            requests: 0,
            initialized: false,
            process: 0,
            probe: None,
        }
    }

    /// Installs the platform process-identity probe.
    ///
    /// When installed, the current identity is recorded at instantiation and
    /// [`Self::generate`] and [`Self::reseed`] fail closed if it changes, as it
    /// does in a child after `fork`.
    pub fn set_process_probe(&mut self, probe: fn() -> u64) {
        self.probe = Some(probe);
    }

    /// Fails when the process identity changed since instantiation.
    fn check_process(&self) -> Result<()> {
        if let Some(probe) = self.probe
            && probe() != self.process
        {
            return Err(Error::invalid_state(DETAIL_PROCESS));
        }
        Ok(())
    }

    /// Instantiates the generator from entropy, a nonce, and optional
    /// personalization.
    ///
    /// # Errors
    ///
    /// Rejects entropy shorter than 32 bytes, a nonce shorter than 16 bytes,
    /// or seed material above 128 bytes.
    pub fn instantiate(
        &mut self,
        entropy: &[u8],
        nonce: &[u8],
        personalization: &[u8],
    ) -> Result<()> {
        if entropy.len() < ENTROPY_BYTES {
            return Err(Error::entropy_failure(DETAIL_ENTROPY));
        }
        if nonce.len() < NONCE_BYTES {
            return Err(Error::invalid_length(DETAIL_SEED));
        }
        let mut seed = [0_u8; MAX_SEED_BYTES];
        let length = match concat(&[entropy, nonce, personalization], &mut seed) {
            Ok(length) => length,
            Err(error) => {
                zeroize_volatile(&mut seed);
                return Err(error);
            }
        };
        for byte in self.key.as_mut_secret_slice() {
            *byte = 0;
        }
        for byte in self.value.as_mut_secret_slice() {
            *byte = 1;
        }
        self.requests = 0;
        self.initialized = true;
        let provided = seed.get(..length).unwrap_or(&[]);
        let result = self.update(provided);
        zeroize_volatile(&mut seed);
        if result.is_ok() {
            self.process = self.probe.map(|probe| probe()).unwrap_or(0);
        }
        result
    }

    /// Reseeds the generator.
    ///
    /// # Errors
    ///
    /// Rejects use before instantiation, entropy shorter than 32 bytes, or
    /// seed material above 128 bytes.
    pub fn reseed(&mut self, entropy: &[u8], additional: &[u8]) -> Result<()> {
        self.check_process()?;
        if !self.initialized {
            return Err(Error::not_initialized(DETAIL_STATE));
        }
        if entropy.len() < ENTROPY_BYTES {
            return Err(Error::entropy_failure(DETAIL_ENTROPY));
        }
        if entropy
            .len()
            .checked_add(additional.len())
            .ok_or(Error::overflow(DETAIL_SEED))?
            > MAX_SEED_BYTES
        {
            return Err(Error::invalid_length(DETAIL_SEED));
        }
        let mut seed = [0_u8; MAX_SEED_BYTES];
        let length = match concat(&[entropy, additional], &mut seed) {
            Ok(length) => length,
            Err(error) => {
                zeroize_volatile(&mut seed);
                return Err(error);
            }
        };
        let provided = seed.get(..length).unwrap_or(&[]);
        let result = self.update(provided);
        zeroize_volatile(&mut seed);
        self.requests = 0;
        result
    }

    /// Generates output, optionally mixing additional input.
    ///
    /// On any error the output slice is volatile-zeroized so a failed request
    /// cannot leave a partial secret-derived stream in caller memory.
    ///
    /// # Errors
    ///
    /// Rejects an empty or oversized request, use before instantiation, and a
    /// request after the reseed limit.
    pub fn generate(&mut self, out: &mut [u8], additional: &[u8]) -> Result<()> {
        let result = self.generate_inner(out, additional);
        if result.is_err() {
            zeroize_volatile(out);
        }
        result
    }

    fn generate_inner(&mut self, out: &mut [u8], additional: &[u8]) -> Result<()> {
        self.check_process()?;
        if !self.initialized {
            return Err(Error::not_initialized(DETAIL_STATE));
        }
        if out.is_empty() || out.len() > MAX_REQUEST_BYTES {
            return Err(Error::invalid_length(DETAIL_REQUEST));
        }
        if additional.len() > MAX_SEED_BYTES {
            return Err(Error::invalid_length(DETAIL_SEED));
        }
        if self.requests == MAX_REQUESTS {
            return Err(Error::invalid_state(DETAIL_RESEED));
        }
        self.requests = self.requests.wrapping_add(1);
        if !additional.is_empty() {
            self.update(additional)?;
        }
        let mut offset = 0_usize;
        while offset < out.len() {
            self.step_value()?;
            let remaining = out.len().wrapping_sub(offset);
            let take = remaining.min(HASH_BYTES);
            let end = offset
                .checked_add(take)
                .ok_or(Error::overflow(DETAIL_REQUEST))?;
            let target = out
                .get_mut(offset..end)
                .ok_or(Error::invalid_length(DETAIL_REQUEST))?;
            let source = self
                .value
                .as_secret_slice()
                .get(..take)
                .ok_or(Error::internal(DETAIL_STATE))?;
            target.copy_from_slice(source);
            offset = end;
        }
        self.update(additional)
    }

    /// Zeroizes the state and returns the generator to uninitialized.
    pub fn zeroize(&mut self) {
        self.key.zeroize();
        self.value.zeroize();
        self.requests = 0;
        self.initialized = false;
    }

    fn update(&mut self, provided: &[u8]) -> Result<()> {
        let mut separator = [0_u8; 1];
        let mut next = SecretBytes::<HASH_BYTES>::zeroed();
        hmac_into(
            self.key.as_secret_slice(),
            &[self.value.as_secret_slice(), &separator, provided],
            &mut next,
        )?;
        self.key = next;

        next = SecretBytes::zeroed();
        hmac_into(
            self.key.as_secret_slice(),
            &[self.value.as_secret_slice()],
            &mut next,
        )?;
        self.value = next;

        if !provided.is_empty() {
            separator = [1_u8];
            next = SecretBytes::zeroed();
            hmac_into(
                self.key.as_secret_slice(),
                &[self.value.as_secret_slice(), &separator, provided],
                &mut next,
            )?;
            self.key = next;

            next = SecretBytes::zeroed();
            hmac_into(
                self.key.as_secret_slice(),
                &[self.value.as_secret_slice()],
                &mut next,
            )?;
            self.value = next;
        }
        Ok(())
    }

    fn step_value(&mut self) -> Result<()> {
        let mut next = SecretBytes::zeroed();
        hmac_into(
            self.key.as_secret_slice(),
            &[self.value.as_secret_slice()],
            &mut next,
        )?;
        self.value = next;
        Ok(())
    }
}

impl Default for HmacDrbg {
    fn default() -> Self {
        Self::new()
    }
}

impl Rbg for HmacDrbg {
    fn fill(&mut self, out: &mut [u8]) -> Result<()> {
        self.generate(out, &[])
    }
}
