//! C error type and stable status constants.

use pqcore_types::{Error, ErrorCode};

/// Success status.
pub const PQCORE_OK: i32 = 0;
/// A caller-supplied argument failed validation.
pub const PQCORE_INVALID_ARGUMENT: i32 = -1;
/// A buffer or encoding has the wrong length.
pub const PQCORE_INVALID_LENGTH: i32 = -2;
/// A value is outside its permitted range.
pub const PQCORE_OUT_OF_RANGE: i32 = -3;
/// A checked arithmetic operation would overflow.
pub const PQCORE_OVERFLOW: i32 = -4;
/// The operation or algorithm is not supported.
pub const PQCORE_UNSUPPORTED: i32 = -5;
/// The module or DRBG is not initialized.
pub const PQCORE_NOT_INITIALIZED: i32 = -6;
/// The operation is not valid for the current lifecycle state.
pub const PQCORE_INVALID_STATE: i32 = -7;
/// A known-answer self-test failed.
pub const PQCORE_SELF_TEST_FAILED: i32 = -8;
/// The software integrity test failed.
pub const PQCORE_INTEGRITY_FAILED: i32 = -9;
/// The entropy source failed.
pub const PQCORE_ENTROPY_FAILURE: i32 = -10;
/// Authentication or signature verification failed.
pub const PQCORE_AUTHENTICATION_FAILED: i32 = -11;
/// An internal invariant was violated.
pub const PQCORE_INTERNAL: i32 = -12;

pub(crate) const DETAIL_NULL_POINTER: u32 = 0x1001;

/// Error value returned by every C entry point.
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PqcoreError {
    /// Stable status code.
    pub code: i32,
    /// Module-defined detail value.
    pub detail: u32,
}

impl PqcoreError {
    pub(crate) const OK: Self = Self {
        code: PQCORE_OK,
        detail: 0,
    };

    /// Converts an internal error into its C representation.
    pub const fn from_error(error: Error) -> Self {
        Self {
            code: error.status(),
            detail: error.detail(),
        }
    }

    /// Returns `true` when the status is success.
    pub const fn is_ok(self) -> bool {
        self.code == PQCORE_OK
    }

    pub(crate) const fn invalid_argument(detail: u32) -> Self {
        Self {
            code: PQCORE_INVALID_ARGUMENT,
            detail,
        }
    }
}

const _: () = assert!(PQCORE_OK == ErrorCode::Ok.status());
const _: () = assert!(PQCORE_INVALID_ARGUMENT == ErrorCode::InvalidArgument.status());
const _: () = assert!(PQCORE_INVALID_LENGTH == ErrorCode::InvalidLength.status());
const _: () = assert!(PQCORE_OUT_OF_RANGE == ErrorCode::OutOfRange.status());
const _: () = assert!(PQCORE_OVERFLOW == ErrorCode::Overflow.status());
const _: () = assert!(PQCORE_UNSUPPORTED == ErrorCode::Unsupported.status());
const _: () = assert!(PQCORE_NOT_INITIALIZED == ErrorCode::NotInitialized.status());
const _: () = assert!(PQCORE_INVALID_STATE == ErrorCode::InvalidState.status());
const _: () = assert!(PQCORE_SELF_TEST_FAILED == ErrorCode::SelfTestFailed.status());
const _: () = assert!(PQCORE_INTEGRITY_FAILED == ErrorCode::IntegrityFailed.status());
const _: () = assert!(PQCORE_ENTROPY_FAILURE == ErrorCode::EntropyFailure.status());
const _: () = assert!(PQCORE_AUTHENTICATION_FAILED == ErrorCode::AuthenticationFailed.status());
const _: () = assert!(PQCORE_INTERNAL == ErrorCode::Internal.status());
const _: () = assert!(core::mem::size_of::<PqcoreError>() == 8);
const _: () = assert!(core::mem::align_of::<PqcoreError>() == 4);
const _: () = assert!(core::mem::offset_of!(PqcoreError, code) == 0);
const _: () = assert!(core::mem::offset_of!(PqcoreError, detail) == 4);
