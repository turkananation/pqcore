//! Bare-metal platform adapter.
//!
//! The board supplies entropy through [`BoardEntropy`] and maps the module
//! image through [`BoardIntegrityRegion`]. No RNG or flash driver is assumed.

#![no_std]
#![forbid(unsafe_code)]

use pqcore_drbg::EntropySource;
use pqcore_module::integrity::{INTEGRITY_DIGEST_BYTES, SliceIntegrityRegion};
use pqcore_types::Result;

/// Entropy supplied by board firmware.
pub struct BoardEntropy<F> {
    fill: F,
}

impl<F> BoardEntropy<F>
where
    F: FnMut(&mut [u8]) -> Result<()>,
{
    /// Wraps the board entropy callback.
    pub const fn new(fill: F) -> Self {
        Self { fill }
    }
}

impl<F> EntropySource for BoardEntropy<F>
where
    F: FnMut(&mut [u8]) -> Result<()>,
{
    fn fill(&mut self, out: &mut [u8]) -> Result<()> {
        (self.fill)(out)
    }
}

/// Integrity region over a memory-mapped module image.
pub type BoardIntegrityRegion<'a> = SliceIntegrityRegion<'a>;

/// Binds a mapped image and expected digest.
pub const fn board_integrity_region<'a>(
    image: &'a [u8],
    expected: &'a [u8; INTEGRITY_DIGEST_BYTES],
) -> BoardIntegrityRegion<'a> {
    SliceIntegrityRegion::new(image, expected)
}
