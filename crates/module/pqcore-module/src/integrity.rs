//! Software integrity measurement contract.
//!
//! The module streams the image through [`IntegrityRegion`], hashes it with
//! SHA-256, and compares to the expected digest in constant time before any
//! service. A CMVP-accepted integrity mechanism for Rust binaries is an open
//! decision (D-P4); this scaffold does not claim one.

use pqcore_types::error::{Error, Result};

/// Digest length in bytes.
pub const INTEGRITY_DIGEST_BYTES: usize = 32;

const DETAIL_RANGE: u32 = 0x0801;

/// Streams the module image and supplies its expected digest.
pub trait IntegrityRegion {
    /// Reads the next chunk into `out`, returning the byte count; zero ends.
    ///
    /// # Errors
    ///
    /// Returns a typed error when the platform cannot read the image.
    fn read(&mut self, out: &mut [u8]) -> Result<usize>;

    /// Returns the expected SHA-256 digest of the whole image.
    fn expected_digest(&self) -> &[u8; INTEGRITY_DIGEST_BYTES];
}

/// Integrity region over an in-memory image.
pub struct SliceIntegrityRegion<'a> {
    image: &'a [u8],
    position: usize,
    expected: &'a [u8; INTEGRITY_DIGEST_BYTES],
}

impl<'a> SliceIntegrityRegion<'a> {
    /// Creates a region over `image` with `expected`.
    pub const fn new(image: &'a [u8], expected: &'a [u8; INTEGRITY_DIGEST_BYTES]) -> Self {
        Self {
            image,
            position: 0,
            expected,
        }
    }
}

impl IntegrityRegion for SliceIntegrityRegion<'_> {
    fn read(&mut self, out: &mut [u8]) -> Result<usize> {
        let remaining = self.image.len().saturating_sub(self.position);
        let take = out.len().min(remaining);
        let end = self.position.wrapping_add(take);
        let source = self
            .image
            .get(self.position..end)
            .ok_or(Error::out_of_range(DETAIL_RANGE))?;
        let target = out
            .get_mut(..take)
            .ok_or(Error::out_of_range(DETAIL_RANGE))?;
        target.copy_from_slice(source);
        self.position = end;
        Ok(take)
    }

    fn expected_digest(&self) -> &[u8; INTEGRITY_DIGEST_BYTES] {
        self.expected
    }
}
