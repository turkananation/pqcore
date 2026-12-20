//! Checked, conditioned entropy adapter for the module boundary.

use pqcore_hash::Shake256;
use pqcore_secret::zeroize_volatile;
use pqcore_types::error::{Error, Result};
use pqcore_types::traits::Entropy;

use crate::health::{HealthMonitor, HealthTestConfig};

const DOMAIN_TAG: &[u8] = b"PQCore-Entropy-Conditioner-v1";
const DETAIL_CONFIG: u32 = 0x0E05;
const DETAIL_LATCHED: u32 = 0x0E04;
const DETAIL_STARTUP: u32 = 0x0E03;
const DETAIL_CONDITION: u32 = 0x0E06;
const MIN_RAW_BYTES: usize = 32;
const RAW_CHUNK_BYTES: usize = 32;

/// Unconditioned raw entropy source.
///
/// Any [`Entropy`] implementation is automatically a raw source through the
/// blanket implementation. Sources that intentionally expose only raw bytes
/// (such as a QRNG transport adapter) implement this trait directly.
pub trait RawEntropySource {
    /// Fills `out` with unconditioned bytes.
    ///
    /// # Errors
    ///
    /// Returns a typed error when the device fails or rejects the request.
    fn fill_raw(&mut self, out: &mut [u8]) -> Result<()>;
}

impl<T: Entropy> RawEntropySource for T {
    fn fill_raw(&mut self, out: &mut [u8]) -> Result<()> {
        self.fill(out)
    }
}

/// Applies SHAKE256 conditioning with domain separation and length framing.
///
/// On any error `out` is volatile-zeroized.
///
/// # Errors
///
/// Rejects empty raw input or output and propagates hash failures.
pub fn condition_entropy(raw: &[u8], personalization: &[u8], out: &mut [u8]) -> Result<()> {
    let result = condition_entropy_inner(raw, personalization, out);
    if result.is_err() {
        zeroize_volatile(out);
    }
    result
}

fn condition_entropy_inner(raw: &[u8], personalization: &[u8], out: &mut [u8]) -> Result<()> {
    if raw.is_empty() || out.is_empty() {
        return Err(Error::invalid_length(DETAIL_CONDITION));
    }
    let raw_length = u64::try_from(raw.len()).map_err(|_| Error::overflow(DETAIL_CONDITION))?;
    let mut shake = Shake256::new()?;
    begin_conditioning(&mut shake, personalization, raw_length)?;
    shake.update(raw)?;
    shake.squeeze(out)
}

fn begin_conditioning(shake: &mut Shake256, personalization: &[u8], raw_length: u64) -> Result<()> {
    let personalization_length = u32::try_from(personalization.len())
        .map_err(|_| Error::invalid_length(DETAIL_CONDITION))?;
    shake.update(DOMAIN_TAG)?;
    shake.update(&personalization_length.to_be_bytes())?;
    shake.update(personalization)?;
    shake.update(&raw_length.to_be_bytes())?;
    Ok(())
}

/// Health-tested and SHAKE256-conditioned wrapper around a raw source.
///
/// Startup runs lazily on the first non-empty request, consumes
/// `startup_samples` raw bytes through the continuous tests, checks symbol
/// diversity, and then allows conditioning requests. Any failure latches and
/// every later call fails closed with an entropy error.
pub struct CheckedEntropy<R: RawEntropySource> {
    source: R,
    config: HealthTestConfig,
    health: HealthMonitor,
    personalization: &'static [u8],
    started: bool,
    latched: Option<Error>,
}

impl<R: RawEntropySource> CheckedEntropy<R> {
    /// Creates the adapter.
    ///
    /// # Errors
    ///
    /// Rejects invalid health-test configuration.
    pub fn new(
        source: R,
        config: HealthTestConfig,
        personalization: &'static [u8],
    ) -> Result<Self> {
        config.validate()?;
        let startup_usize = usize::try_from(config.startup_samples)
            .map_err(|_| Error::invalid_argument(DETAIL_CONFIG))?;
        if startup_usize == 0 {
            return Err(Error::invalid_argument(DETAIL_CONFIG));
        }
        Ok(Self {
            source,
            config,
            health: HealthMonitor::new(config)?,
            personalization,
            started: false,
            latched: None,
        })
    }

    /// Returns whether startup has completed successfully.
    pub const fn started(&self) -> bool {
        self.started
    }

    /// Returns whether a failure has been latched.
    pub const fn latched(&self) -> bool {
        self.latched.is_some()
    }

    /// Runs the one-time startup health check.
    ///
    /// # Errors
    ///
    /// Rejects a latched adapter and latches any source, health, or diversity
    /// failure.
    pub fn start(&mut self) -> Result<()> {
        self.check_latched()?;
        if self.started {
            return Ok(());
        }
        self.run_startup()?;
        self.started = true;
        Ok(())
    }

    /// Fills `out` with conditioned bytes.
    ///
    /// On any error `out` is volatile-zeroized.
    ///
    /// # Errors
    ///
    /// Rejects a latched adapter and latches source, health, diversity, or
    /// conditioning failures.
    pub fn fill(&mut self, out: &mut [u8]) -> Result<()> {
        let result = self.fill_inner(out);
        if result.is_err() {
            zeroize_volatile(out);
        }
        result
    }

    fn fill_inner(&mut self, out: &mut [u8]) -> Result<()> {
        self.check_latched()?;
        if out.is_empty() {
            return Ok(());
        }
        if !self.started {
            self.start()?;
        }
        let required = out.len().max(MIN_RAW_BYTES);
        let raw_length = u64::try_from(required).map_err(|_| Error::overflow(DETAIL_CONDITION))?;
        let mut shake = match Shake256::new() {
            Ok(shake) => shake,
            Err(error) => return Err(self.latch(error)),
        };
        if let Err(error) = begin_conditioning(&mut shake, self.personalization, raw_length) {
            return Err(self.latch(error));
        }
        self.absorb_conditioned_raw(&mut shake, required)?;
        if let Err(error) = shake.squeeze(out) {
            return Err(self.latch(error));
        }
        Ok(())
    }

    fn check_latched(&self) -> Result<()> {
        match self.latched {
            Some(_) => Err(Error::entropy_failure(DETAIL_LATCHED)),
            None => Ok(()),
        }
    }

    fn latch(&mut self, error: Error) -> Error {
        self.latched = Some(error);
        error
    }

    fn run_startup(&mut self) -> Result<()> {
        let total = usize::try_from(self.config.startup_samples)
            .map_err(|_| Error::invalid_argument(DETAIL_CONFIG))?;
        let mut remaining = total;
        let mut chunk = [0_u8; RAW_CHUNK_BYTES];
        while remaining > 0 {
            let take = remaining.min(RAW_CHUNK_BYTES);
            let prefix = match chunk.get_mut(..take) {
                Some(prefix) => prefix,
                None => {
                    let error = Error::internal(DETAIL_STARTUP);
                    zeroize_volatile(&mut chunk);
                    return Err(self.latch(error));
                }
            };
            if let Err(error) = self.source.fill_raw(prefix) {
                zeroize_volatile(&mut chunk);
                return Err(self.latch(error));
            }
            for byte in prefix.iter() {
                if let Err(error) = self.health.observe(*byte) {
                    zeroize_volatile(&mut chunk);
                    return Err(self.latch(error));
                }
            }
            zeroize_volatile(&mut chunk);
            remaining = remaining.saturating_sub(take);
        }
        if self.health.distinct_symbols() < self.config.startup_distinct_min {
            let error = Error::entropy_failure(DETAIL_STARTUP);
            return Err(self.latch(error));
        }
        Ok(())
    }

    fn absorb_conditioned_raw(&mut self, shake: &mut Shake256, required: usize) -> Result<()> {
        let mut remaining = required;
        let mut chunk = [0_u8; RAW_CHUNK_BYTES];
        while remaining > 0 {
            let take = remaining.min(RAW_CHUNK_BYTES);
            let prefix = match chunk.get_mut(..take) {
                Some(prefix) => prefix,
                None => {
                    let error = Error::internal(DETAIL_CONDITION);
                    zeroize_volatile(&mut chunk);
                    return Err(self.latch(error));
                }
            };
            if let Err(error) = self.source.fill_raw(prefix) {
                zeroize_volatile(&mut chunk);
                return Err(self.latch(error));
            }
            for byte in prefix.iter() {
                if let Err(error) = self.health.observe(*byte) {
                    zeroize_volatile(&mut chunk);
                    return Err(self.latch(error));
                }
            }
            if let Err(error) = shake.update(prefix) {
                zeroize_volatile(&mut chunk);
                return Err(self.latch(error));
            }
            zeroize_volatile(&mut chunk);
            remaining = remaining.saturating_sub(take);
        }
        Ok(())
    }
}

impl<R: RawEntropySource> Entropy for CheckedEntropy<R> {
    fn fill(&mut self, out: &mut [u8]) -> Result<()> {
        CheckedEntropy::fill(self, out)
    }
}
