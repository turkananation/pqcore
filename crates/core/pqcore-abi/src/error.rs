//! Shared ABI error type.
//!
//! These errors describe contract violations in this crate only. A native
//! layer keeps its own error type and maps through [`AbiError::status`] when it
//! needs a canonical class.

use crate::status::Status;

/// Result alias used by the shared ABI crate.
pub type AbiResult<T> = core::result::Result<T, AbiError>;

/// Contract violation in the shared ABI.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AbiError {
    /// The encoded key handle is zero or names no known class.
    InvalidKeyHandle,
    /// The key class is not one this version understands.
    InvalidKeyClass,
    /// The generation field is zero.
    InvalidGeneration,
    /// The epoch is zero.
    InvalidEpoch,
    /// A snapshot or token belongs to another epoch.
    EpochMismatch,
    /// A request or token belongs to another key.
    KeyMismatch,
    /// The reservation state machine does not allow this operation.
    ReservationState,
    /// The token was already consumed, or was issued before a crash.
    StaleToken,
    /// A durable counter would move backwards.
    Rollback,
    /// The index space or request counter is exhausted.
    Exhausted,
    /// Checked arithmetic overflowed.
    SequenceOverflow,
    /// A numeric status is not a canonical value.
    InvalidStatus,
    /// A caller-supplied argument failed validation.
    InvalidArgument,
    /// No entropy callback was supplied.
    CallbackUnavailable,
}

impl AbiError {
    /// Returns the canonical status class for this error.
    pub const fn status(self) -> Status {
        match self {
            Self::InvalidKeyHandle
            | Self::InvalidKeyClass
            | Self::InvalidGeneration
            | Self::InvalidEpoch
            | Self::EpochMismatch
            | Self::KeyMismatch
            | Self::InvalidStatus
            | Self::InvalidArgument => Status::InvalidArgument,
            Self::ReservationState | Self::StaleToken => Status::InvalidState,
            Self::Rollback => Status::Rollback,
            Self::Exhausted | Self::SequenceOverflow => Status::Exhausted,
            Self::CallbackUnavailable => Status::Entropy,
        }
    }

    /// Returns a stable short name.
    pub const fn name(self) -> &'static str {
        match self {
            Self::InvalidKeyHandle => "invalid-key-handle",
            Self::InvalidKeyClass => "invalid-key-class",
            Self::InvalidGeneration => "invalid-generation",
            Self::InvalidEpoch => "invalid-epoch",
            Self::EpochMismatch => "epoch-mismatch",
            Self::KeyMismatch => "key-mismatch",
            Self::ReservationState => "reservation-state",
            Self::StaleToken => "stale-token",
            Self::Rollback => "rollback",
            Self::Exhausted => "exhausted",
            Self::SequenceOverflow => "sequence-overflow",
            Self::InvalidStatus => "invalid-status",
            Self::InvalidArgument => "invalid-argument",
            Self::CallbackUnavailable => "callback-unavailable",
        }
    }
}

impl core::fmt::Display for AbiError {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(formatter, "pqcore-abi error {}", self.name())
    }
}

impl core::error::Error for AbiError {}
