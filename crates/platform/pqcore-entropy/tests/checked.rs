//! Checked entropy adapter fail-closed and conditioning tests.

use pqcore_entropy::{CheckedEntropy, HealthTestConfig, RawEntropySource};
use pqcore_types::traits::Entropy;
use pqcore_types::{ErrorCode, Result};

struct PatternSource {
    state: u32,
    flip: bool,
    mode: Mode,
}

#[derive(Clone, Copy)]
enum Mode {
    PseudoRandom,
    Stuck(u8),
    Alternating(u8, u8),
    FailAt { remaining_calls: u32 },
    PseudoThenFail { remaining_bytes: usize },
}

impl PatternSource {
    const fn pseudo_random(seed: u32) -> Self {
        Self {
            state: seed,
            flip: false,
            mode: Mode::PseudoRandom,
        }
    }

    const fn stuck(byte: u8) -> Self {
        Self {
            state: 0,
            flip: false,
            mode: Mode::Stuck(byte),
        }
    }

    const fn alternating(first: u8, second: u8) -> Self {
        Self {
            state: 0,
            flip: false,
            mode: Mode::Alternating(first, second),
        }
    }
}

impl PatternSource {
    fn next_byte(&mut self) -> u8 {
        self.state = self
            .state
            .wrapping_mul(1_664_525)
            .wrapping_add(1_013_904_223);
        u8::try_from(self.state.wrapping_shr(16) & 0xFF).unwrap_or_default()
    }
}

impl RawEntropySource for PatternSource {
    fn fill_raw(&mut self, out: &mut [u8]) -> Result<()> {
        match self.mode {
            Mode::PseudoRandom => {
                for slot in out.iter_mut() {
                    *slot = self.next_byte();
                }
                Ok(())
            }
            Mode::Stuck(byte) => {
                out.fill(byte);
                Ok(())
            }
            Mode::Alternating(first, second) => {
                for slot in out.iter_mut() {
                    *slot = if self.flip { second } else { first };
                    self.flip = !self.flip;
                }
                Ok(())
            }
            Mode::FailAt { remaining_calls } => {
                if remaining_calls == 0 {
                    return Err(pqcore_types::Error::entropy_failure(0x0E30));
                }
                self.mode = Mode::FailAt {
                    remaining_calls: remaining_calls.saturating_sub(1),
                };
                for slot in out.iter_mut() {
                    *slot = self.next_byte();
                }
                Ok(())
            }
            Mode::PseudoThenFail { remaining_bytes } => {
                if remaining_bytes < out.len() {
                    return Err(pqcore_types::Error::entropy_failure(0x0E31));
                }
                for slot in out.iter_mut() {
                    *slot = self.next_byte();
                }
                self.mode = Mode::PseudoThenFail {
                    remaining_bytes: remaining_bytes.saturating_sub(out.len()),
                };
                Ok(())
            }
        }
    }
}

const DEFAULT_PERSONALIZATION: &[u8] = b"pqcore-entropy-test";

// REQ: PQC-FIPS-009
#[test]
fn conditioned_output_starts_up_and_changes_between_calls() -> Result<()> {
    let mut entropy = CheckedEntropy::new(
        PatternSource::pseudo_random(0x1234_5678),
        HealthTestConfig::default(),
        DEFAULT_PERSONALIZATION,
    )?;
    assert!(!entropy.started());
    let mut first = [0_u8; 32];
    let mut second = [0_u8; 32];
    entropy.fill(&mut first)?;
    entropy.fill(&mut second)?;
    assert!(entropy.started());
    assert!(!entropy.latched());
    assert_ne!(first, second);
    assert!(first.iter().any(|byte| *byte != 0));
    let mut empty = [];
    assert!(entropy.fill(&mut empty).is_ok());
    Ok(())
}

// REQ: PQC-FIPS-009
#[test]
fn stuck_and_alternating_sources_latch_and_fail_closed() -> Result<()> {
    let mut stuck = CheckedEntropy::new(
        PatternSource::stuck(0xA5),
        HealthTestConfig::default(),
        DEFAULT_PERSONALIZATION,
    )?;
    let mut out = [0_u8; 32];
    assert_eq!(
        stuck.fill(&mut out).err().map(|error| error.code()),
        Some(ErrorCode::EntropyFailure)
    );
    assert!(stuck.latched());
    assert_eq!(
        stuck.fill(&mut out).err().map(|error| error.code()),
        Some(ErrorCode::EntropyFailure)
    );
    assert_eq!(
        stuck.start().err().map(|error| error.code()),
        Some(ErrorCode::EntropyFailure)
    );

    let mut conditional = CheckedEntropy::new(
        PatternSource::alternating(0x00, 0xFF),
        HealthTestConfig::default(),
        DEFAULT_PERSONALIZATION,
    )?;
    assert_eq!(
        conditional.fill(&mut out).err().map(|error| error.code()),
        Some(ErrorCode::EntropyFailure)
    );
    assert!(conditional.latched());
    Ok(())
}

// REQ: PQC-FIPS-009
#[test]
fn startup_diversity_and_source_errors_latch() -> Result<()> {
    let config = HealthTestConfig {
        repetition_cutoff: 4,
        adaptive_window: 8,
        adaptive_cutoff: 8,
        startup_samples: 64,
        startup_distinct_min: 16,
    };
    let mut low_diversity = CheckedEntropy::new(
        PatternSource::alternating(0x00, 0xFF),
        config,
        DEFAULT_PERSONALIZATION,
    )?;
    let mut out = [0_u8; 32];
    assert_eq!(
        low_diversity.fill(&mut out).err().map(|error| error.code()),
        Some(ErrorCode::EntropyFailure)
    );
    assert!(low_diversity.latched());
    assert!(!low_diversity.started());

    let failing = PatternSource {
        state: 7,
        flip: false,
        mode: Mode::FailAt { remaining_calls: 0 },
    };
    let mut failed = CheckedEntropy::new(
        failing,
        HealthTestConfig::default(),
        DEFAULT_PERSONALIZATION,
    )?;
    assert_eq!(
        failed.fill(&mut out).err().map(|error| error.code()),
        Some(ErrorCode::EntropyFailure)
    );
    assert!(failed.latched());
    assert_eq!(
        failed.fill(&mut out).err().map(|error| error.code()),
        Some(ErrorCode::EntropyFailure)
    );
    Ok(())
}

// REQ: PQC-FIPS-009
#[test]
fn personalization_and_trait_entry_point_are_deterministic() -> Result<()> {
    let mut first = CheckedEntropy::new(
        PatternSource::pseudo_random(0xCAFE_BABE),
        HealthTestConfig::default(),
        b"platform-a",
    )?;
    let mut second = CheckedEntropy::new(
        PatternSource::pseudo_random(0xCAFE_BABE),
        HealthTestConfig::default(),
        b"platform-b",
    )?;
    let mut first_out = [0_u8; 48];
    let mut second_out = [0_u8; 48];
    Entropy::fill(&mut first, &mut first_out)?;
    Entropy::fill(&mut second, &mut second_out)?;
    assert_ne!(first_out, second_out);

    let mut raw_source = PatternSource::pseudo_random(0xCAFE_BABE);
    let mut raw = [0_u8; 32];
    raw_source.fill_raw(&mut raw)?;
    assert!(raw.iter().any(|byte| *byte != 0));
    Ok(())
}

// REQ: PQC-FIPS-009
#[test]
fn post_startup_source_failure_latches() -> Result<()> {
    let config = HealthTestConfig {
        repetition_cutoff: 4,
        adaptive_window: 64,
        adaptive_cutoff: 8,
        startup_samples: 32,
        startup_distinct_min: 16,
    };
    let failing = PatternSource {
        state: 0x0BAD_F00D,
        flip: false,
        mode: Mode::PseudoThenFail {
            remaining_bytes: 64,
        },
    };
    let mut entropy = CheckedEntropy::new(failing, config, DEFAULT_PERSONALIZATION)?;
    assert!(entropy.start().is_ok());
    let mut first = [0_u8; 32];
    let mut second = [0_u8; 32];
    entropy.fill(&mut first)?;
    assert_eq!(
        entropy.fill(&mut second).err().map(|error| error.code()),
        Some(ErrorCode::EntropyFailure)
    );
    assert!(entropy.latched());
    Ok(())
}
