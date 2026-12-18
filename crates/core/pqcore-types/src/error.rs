//! Stable status codes and typed errors for PQCore.
//!
//! Numeric values are part of the C ABI and Security Policy contract. Existing
//! discriminants are never renumbered.

use core::fmt;

/// Exhaustive status code returned by every fallible PQCore operation.
#[repr(i32)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ErrorCode {
    /// Operation completed successfully.
    Ok = 0,
    /// A caller-supplied argument failed validation.
    InvalidArgument = -1,
    /// A buffer or encoding has the wrong length.
    InvalidLength = -2,
    /// A value is outside its permitted range.
    OutOfRange = -3,
    /// A checked arithmetic operation would overflow.
    Overflow = -4,
    /// The operation or algorithm is not supported.
    Unsupported = -5,
    /// The module or DRBG is not initialized.
    NotInitialized = -6,
    /// The operation is not valid for the current lifecycle state.
    InvalidState = -7,
    /// A known-answer self-test failed.
    SelfTestFailed = -8,
    /// The software integrity test failed.
    IntegrityFailed = -9,
    /// The entropy source failed.
    EntropyFailure = -10,
    /// Authentication or signature verification failed.
    AuthenticationFailed = -11,
    /// An internal invariant was violated.
    Internal = -12,
}

impl ErrorCode {
    /// Returns the stable numeric status used across the C ABI.
    pub const fn status(self) -> i32 {
        match self {
            Self::Ok => 0,
            Self::InvalidArgument => -1,
            Self::InvalidLength => -2,
            Self::OutOfRange => -3,
            Self::Overflow => -4,
            Self::Unsupported => -5,
            Self::NotInitialized => -6,
            Self::InvalidState => -7,
            Self::SelfTestFailed => -8,
            Self::IntegrityFailed => -9,
            Self::EntropyFailure => -10,
            Self::AuthenticationFailed => -11,
            Self::Internal => -12,
        }
    }

    /// Decodes a stable numeric status, returning `None` for unknown values.
    pub const fn from_status(status: i32) -> Option<Self> {
        match status {
            0 => Some(Self::Ok),
            -1 => Some(Self::InvalidArgument),
            -2 => Some(Self::InvalidLength),
            -3 => Some(Self::OutOfRange),
            -4 => Some(Self::Overflow),
            -5 => Some(Self::Unsupported),
            -6 => Some(Self::NotInitialized),
            -7 => Some(Self::InvalidState),
            -8 => Some(Self::SelfTestFailed),
            -9 => Some(Self::IntegrityFailed),
            -10 => Some(Self::EntropyFailure),
            -11 => Some(Self::AuthenticationFailed),
            -12 => Some(Self::Internal),
            _ => None,
        }
    }
}

/// Error value with a stable status code and a small numeric detail field.
///
/// The layout is fixed at eight bytes so the same value crosses the C ABI.
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Error {
    pub(crate) code: ErrorCode,
    pub(crate) detail: u32,
}

impl Error {
    /// Creates an error from a status code and a module-defined detail value.
    pub const fn new(code: ErrorCode, detail: u32) -> Self {
        Self { code, detail }
    }

    /// Returns the status code.
    pub const fn code(self) -> ErrorCode {
        self.code
    }

    /// Returns the module-defined detail value.
    pub const fn detail(self) -> u32 {
        self.detail
    }

    /// Returns the stable numeric status.
    pub const fn status(self) -> i32 {
        self.code.status()
    }

    /// Returns `true` when the status is [`ErrorCode::Ok`].
    pub const fn is_ok(self) -> bool {
        matches!(self.code, ErrorCode::Ok)
    }

    /// Creates an invalid-argument error.
    pub const fn invalid_argument(detail: u32) -> Self {
        Self::new(ErrorCode::InvalidArgument, detail)
    }

    /// Creates an invalid-length error.
    pub const fn invalid_length(detail: u32) -> Self {
        Self::new(ErrorCode::InvalidLength, detail)
    }

    /// Creates an out-of-range error.
    pub const fn out_of_range(detail: u32) -> Self {
        Self::new(ErrorCode::OutOfRange, detail)
    }

    /// Creates an overflow error.
    pub const fn overflow(detail: u32) -> Self {
        Self::new(ErrorCode::Overflow, detail)
    }

    /// Creates an unsupported-operation error.
    pub const fn unsupported(detail: u32) -> Self {
        Self::new(ErrorCode::Unsupported, detail)
    }

    /// Creates a not-initialized error.
    pub const fn not_initialized(detail: u32) -> Self {
        Self::new(ErrorCode::NotInitialized, detail)
    }

    /// Creates an invalid-state error.
    pub const fn invalid_state(detail: u32) -> Self {
        Self::new(ErrorCode::InvalidState, detail)
    }

    /// Creates a self-test failure.
    pub const fn self_test_failed(detail: u32) -> Self {
        Self::new(ErrorCode::SelfTestFailed, detail)
    }

    /// Creates an integrity failure.
    pub const fn integrity_failed(detail: u32) -> Self {
        Self::new(ErrorCode::IntegrityFailed, detail)
    }

    /// Creates an entropy failure.
    pub const fn entropy_failure(detail: u32) -> Self {
        Self::new(ErrorCode::EntropyFailure, detail)
    }

    /// Creates an authentication failure.
    pub const fn authentication_failed(detail: u32) -> Self {
        Self::new(ErrorCode::AuthenticationFailed, detail)
    }

    /// Creates an internal-invariant error.
    pub const fn internal(detail: u32) -> Self {
        Self::new(ErrorCode::Internal, detail)
    }
}

impl fmt::Display for Error {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = match self.code {
            ErrorCode::Ok => "ok",
            ErrorCode::InvalidArgument => "invalid-argument",
            ErrorCode::InvalidLength => "invalid-length",
            ErrorCode::OutOfRange => "out-of-range",
            ErrorCode::Overflow => "overflow",
            ErrorCode::Unsupported => "unsupported",
            ErrorCode::NotInitialized => "not-initialized",
            ErrorCode::InvalidState => "invalid-state",
            ErrorCode::SelfTestFailed => "self-test-failed",
            ErrorCode::IntegrityFailed => "integrity-failed",
            ErrorCode::EntropyFailure => "entropy-failure",
            ErrorCode::AuthenticationFailed => "authentication-failed",
            ErrorCode::Internal => "internal",
        };
        write!(
            formatter,
            "pqcore error {name} (detail {:#010x})",
            self.detail
        )
    }
}

impl core::error::Error for Error {}

/// Result alias used by every PQCore crate.
pub type Result<T> = core::result::Result<T, Error>;
