//! Entropy-source declarations for key generation.
//!
//! A declaration records what the operational environment claims about its
//! entropy source. The module cannot verify the claim; it only refuses to
//! generate keys when no sufficient declaration exists. This is the seam
//! required by PQC-FIPS-009 and is not an entropy assessment.

use crate::error::{Error, Result};

const DETAIL_BITS: u32 = 0x0F02;

/// Minimum assessed min-entropy required before key generation, in bits.
///
/// The boundary DRBG is HMAC_DRBG-SHA256 and is seeded with 256 entropy bits
/// plus a 128-bit nonce, so a source claiming less cannot seed it honestly.
pub const MIN_KEYGEN_ENTROPY_BITS: u16 = 256;

/// Class of entropy source behind a declaration.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EntropySourceClass {
    /// Operating-system CSPRNG.
    OsCsprng,
    /// Hardware true random number generator.
    HardwareTrng,
    /// Quantum random number generator.
    Qrng,
    /// Mix of operating-system and hardware sources.
    Hybrid,
    /// Deterministic mock used only in tests.
    TestMock,
}

impl EntropySourceClass {
    /// Returns a stable short name for documentation and reporting.
    pub const fn name(self) -> &'static str {
        match self {
            Self::OsCsprng => "os-csprng",
            Self::HardwareTrng => "hardware-trng",
            Self::Qrng => "qrng",
            Self::Hybrid => "hybrid",
            Self::TestMock => "test-mock",
        }
    }
}

/// Declared properties of the entropy source used to seed the module DRBG.
///
/// This is an attestation by the integrator, not evidence collected by the
/// module. It exists so key generation can refuse an undeclared or
/// insufficient source and so the Security Policy can record the claimed
/// source class.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EntropyDeclaration {
    class: EntropySourceClass,
    assessed_min_entropy_bits: u16,
}

impl EntropyDeclaration {
    /// Creates a declaration from an integrator's assessment.
    ///
    /// # Errors
    ///
    /// Rejects a zero claim or a value above 4096 bits as implausible.
    pub fn new(class: EntropySourceClass, assessed_min_entropy_bits: u16) -> Result<Self> {
        if assessed_min_entropy_bits == 0 || assessed_min_entropy_bits > 4096 {
            return Err(Error::invalid_argument(DETAIL_BITS));
        }
        Ok(Self {
            class,
            assessed_min_entropy_bits,
        })
    }

    /// Returns the declared source class.
    pub const fn class(self) -> EntropySourceClass {
        self.class
    }

    /// Returns the declared assessed min-entropy in bits.
    pub const fn assessed_min_entropy_bits(self) -> u16 {
        self.assessed_min_entropy_bits
    }

    /// Returns whether the claim reaches the key-generation minimum.
    ///
    /// A [`EntropySourceClass::TestMock`] source is refused unless the
    /// `test-entropy` feature is enabled, so a production build cannot generate
    /// keys from a deterministic mock. The C ABI constant stays available.
    pub const fn is_sufficient_for_keygen(self) -> bool {
        if matches!(self.class, EntropySourceClass::TestMock) && !cfg!(feature = "test-entropy") {
            return false;
        }
        self.assessed_min_entropy_bits >= MIN_KEYGEN_ENTROPY_BITS
    }
}
