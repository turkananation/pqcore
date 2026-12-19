//! SP 800-90B-style continuous health tests and startup sanity checks.
//!
//! These tests implement the repetition-count and adaptive-proportion test
//! shapes described by NIST SP 800-90B, with explicit caller-supplied
//! parameters. They are not a validated entropy assessment and do not replace
//! laboratory testing of a physical source.

use pqcore_types::error::{Error, Result};

const DETAIL_CONFIG: u32 = 0x0E05;
const DETAIL_REPETITION: u32 = 0x0E01;
const DETAIL_ADAPTIVE: u32 = 0x0E02;

/// Health-test parameters.
///
/// The defaults are conservative starting values for an 8-bit source assumed
/// to provide full entropy per sample. Production deployments must replace
/// them with parameters derived from the source's assessed min-entropy.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HealthTestConfig {
    /// Number of consecutive identical samples that fails the repetition test.
    pub repetition_cutoff: u32,
    /// Window length in samples for the adaptive-proportion test.
    pub adaptive_window: u32,
    /// Repeated-sample count within the window that fails the test.
    pub adaptive_cutoff: u32,
    /// Raw samples consumed during the one-time startup check.
    pub startup_samples: u32,
    /// Minimum distinct byte values required during startup.
    pub startup_distinct_min: u32,
}

impl HealthTestConfig {
    /// Returns conservative defaults for a nominal 8-bit full-entropy source.
    pub const fn full_entropy_8bit() -> Self {
        Self {
            repetition_cutoff: 4,
            adaptive_window: 1024,
            adaptive_cutoff: 16,
            startup_samples: 1024,
            startup_distinct_min: 32,
        }
    }

    /// Validates the parameter relationships.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::InvalidArgument`](pqcore_types::error::ErrorCode::InvalidArgument)
    /// when a cutoff or window is unusable.
    pub fn validate(self) -> Result<()> {
        if self.repetition_cutoff < 2
            || self.adaptive_window < 2
            || self.adaptive_cutoff < 2
            || self.adaptive_cutoff > self.adaptive_window
            || self.startup_samples < 1
            || self.startup_distinct_min < 1
            || self.startup_distinct_min > 256
        {
            return Err(Error::invalid_argument(DETAIL_CONFIG));
        }
        Ok(())
    }
}

impl Default for HealthTestConfig {
    fn default() -> Self {
        Self::full_entropy_8bit()
    }
}

/// Repetition-count test for consecutive identical samples.
pub struct RepetitionCountTest {
    cutoff: u32,
    last: u8,
    count: u32,
    has_sample: bool,
}

impl RepetitionCountTest {
    /// Creates a test with the given cutoff.
    ///
    /// # Errors
    ///
    /// Rejects a cutoff below two.
    pub fn new(cutoff: u32) -> Result<Self> {
        if cutoff < 2 {
            return Err(Error::invalid_argument(DETAIL_CONFIG));
        }
        Ok(Self {
            cutoff,
            last: 0,
            count: 0,
            has_sample: false,
        })
    }

    /// Observes one sample.
    ///
    /// # Errors
    ///
    /// Returns an entropy failure once identical samples reach the cutoff.
    pub fn observe(&mut self, sample: u8) -> Result<()> {
        if self.has_sample && sample == self.last {
            self.count = self.count.saturating_add(1);
        } else {
            self.last = sample;
            self.count = 1;
            self.has_sample = true;
        }
        if self.count >= self.cutoff {
            return Err(Error::entropy_failure(DETAIL_REPETITION));
        }
        Ok(())
    }
}

/// Adaptive-proportion test over a sliding reset window.
pub struct AdaptiveProportionTest {
    window: u32,
    cutoff: u32,
    position: u32,
    observed: u8,
    occurrences: u32,
}

impl AdaptiveProportionTest {
    /// Creates a test with the given window length and cutoff.
    ///
    /// # Errors
    ///
    /// Rejects windows below two, cutoffs below two, or a cutoff above the
    /// window.
    pub fn new(window: u32, cutoff: u32) -> Result<Self> {
        if window < 2 || cutoff < 2 || cutoff > window {
            return Err(Error::invalid_argument(DETAIL_CONFIG));
        }
        Ok(Self {
            window,
            cutoff,
            position: 0,
            observed: 0,
            occurrences: 0,
        })
    }

    /// Observes one sample.
    ///
    /// # Errors
    ///
    /// Returns an entropy failure when the first sample of a window repeats
    /// at least `cutoff` times.
    pub fn observe(&mut self, sample: u8) -> Result<()> {
        if self.position == 0 {
            self.observed = sample;
            self.occurrences = 1;
            self.position = 1;
            return Ok(());
        }
        if sample == self.observed {
            self.occurrences = self.occurrences.saturating_add(1);
            if self.occurrences >= self.cutoff {
                self.position = 0;
                return Err(Error::entropy_failure(DETAIL_ADAPTIVE));
            }
        }
        self.position = self.position.saturating_add(1);
        if self.position >= self.window {
            self.position = 0;
        }
        Ok(())
    }
}

/// Combined continuous tests plus startup diversity tracking.
pub struct HealthMonitor {
    repetition: RepetitionCountTest,
    adaptive: AdaptiveProportionTest,
    seen: [u64; 4],
    distinct: u32,
}

impl HealthMonitor {
    /// Creates a monitor from validated configuration.
    ///
    /// # Errors
    ///
    /// Rejects invalid configuration or test parameters.
    pub fn new(config: HealthTestConfig) -> Result<Self> {
        config.validate()?;
        Ok(Self {
            repetition: RepetitionCountTest::new(config.repetition_cutoff)?,
            adaptive: AdaptiveProportionTest::new(config.adaptive_window, config.adaptive_cutoff)?,
            seen: [0_u64; 4],
            distinct: 0,
        })
    }

    /// Observes one raw sample through every active test.
    ///
    /// # Errors
    ///
    /// Propagates the first health-test failure.
    pub fn observe(&mut self, sample: u8) -> Result<()> {
        self.repetition.observe(sample)?;
        self.adaptive.observe(sample)?;
        self.record_distinct(sample);
        Ok(())
    }

    /// Returns how many distinct byte values have been observed.
    pub const fn distinct_symbols(&self) -> u32 {
        self.distinct
    }

    fn record_distinct(&mut self, sample: u8) {
        let index = usize::from(sample).wrapping_shr(6);
        let bit = 1_u64.wrapping_shl(u32::from(sample & 63));
        if let Some(word) = self.seen.get_mut(index)
            && (*word & bit) == 0
        {
            *word |= bit;
            self.distinct = self.distinct.saturating_add(1);
        }
    }
}
