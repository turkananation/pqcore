//! Algorithm identifiers.
//!
//! The registry is the single source of algorithm identity. This type is an
//! opaque, non-zero numeric id so new algorithms are data, not new enum
//! variants in the types crate.

use crate::error::{Error, Result};

const DETAIL_ZERO: u32 = 0x0101;

/// Opaque algorithm identifier. Zero is never valid.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct AlgId(u16);

impl AlgId {
    /// Creates an id, rejecting zero.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::InvalidArgument`] for zero.
    ///
    /// [`ErrorCode::InvalidArgument`]: crate::error::ErrorCode::InvalidArgument
    pub const fn new(raw: u16) -> Result<Self> {
        if raw == 0 {
            return Err(Error::invalid_argument(DETAIL_ZERO));
        }
        Ok(Self(raw))
    }

    /// Creates an id for generated registry tables.
    ///
    /// `raw` must be non-zero; the registry generator is responsible for that
    /// invariant.
    pub const fn from_registry(raw: u16) -> Self {
        Self(raw)
    }

    /// Returns the numeric id.
    pub const fn raw(self) -> u16 {
        self.0
    }
}
