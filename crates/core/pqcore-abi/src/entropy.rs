//! FFI-safe entropy callback contract.
//!
//! A platform supplies raw entropy bytes through an `extern "C"` callback; the
//! Rust side owns health testing, conditioning, and policy. The callback is
//! deliberately dumb: it fills a caller-owned buffer and reports success or
//! failure. It is not an entropy assessment and its status is not a validation
//! claim.
//!
//! # Callback contract
//!
//! 1. On success the callback returns [`ENTROPY_CALLBACK_OK`] and has written
//!    exactly `out_len` bytes to `out`.
//! 2. On failure it returns any non-zero value. The buffer contents are then
//!    untrusted, even if the callback wrote some bytes, and the Rust adapter
//!    zeroizes them before returning.
//! 3. The callback must not retain `out` after it returns, and must tolerate
//!    `out_len == 0` by returning success without dereferencing `out`.
//! 4. `context` is opaque to the Rust side and is passed back unchanged.
//! 5. The callback must not unwind across the FFI boundary. A C implementation
//!    cannot, but a Rust implementation must be `extern "C"` and catch or
//!    abort.
//!
//! Calling a callback requires `unsafe` code; this crate is
//! `forbid(unsafe_code)` and only defines the types and classification. The
//! executable adapter lives in `pqcore-ffi`, which documents the safety
//! obligation and performs zeroization.

use core::ffi::c_void;

/// Success value returned by an entropy callback.
pub const ENTROPY_CALLBACK_OK: i32 = 0;

/// Platform entropy fill function.
///
/// # Safety
///
/// The caller must pass a `context` valid for the implementation, and `out`
/// must be valid for `out_len` writes. The implementation must follow the
/// [module contract](self).
pub type EntropyFillFn =
    unsafe extern "C" fn(context: *mut c_void, out: *mut u8, out_len: usize) -> i32;

/// FFI-safe descriptor of one entropy callback.
///
/// The function pointer is nullable so the descriptor can be zero-initialized
/// from C; [`EntropyCallbackDescriptor::fill`] returns `None` in that case and
/// the adapter rejects it instead of calling a null pointer.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct EntropyCallbackDescriptor {
    /// Opaque platform context, passed to the callback unchanged.
    pub context: *mut c_void,
    /// Fill function; `None` in a zero-initialized descriptor.
    pub fill: Option<EntropyFillFn>,
}

impl EntropyCallbackDescriptor {
    /// Creates a descriptor from a context pointer and a fill function.
    pub const fn new(context: *mut c_void, fill: EntropyFillFn) -> Self {
        Self {
            context,
            fill: Some(fill),
        }
    }

    /// Creates an empty descriptor that is always rejected.
    pub const fn empty() -> Self {
        Self {
            context: core::ptr::null_mut(),
            fill: None,
        }
    }

    /// Returns the opaque context pointer passed to the callback.
    pub const fn context(self) -> *mut c_void {
        self.context
    }

    /// Returns the fill function, or `None` for an empty descriptor.
    pub const fn fill(self) -> Option<EntropyFillFn> {
        self.fill
    }

    /// Returns whether a fill function is present.
    pub const fn is_valid(self) -> bool {
        self.fill.is_some()
    }

    /// Validates the descriptor before a call.
    ///
    /// # Errors
    ///
    /// Returns an [`EntropyCallbackError`] with status `-1` when no function
    /// is present.
    pub const fn validate(self) -> Result<(), EntropyCallbackError> {
        if self.is_valid() {
            Ok(())
        } else {
            Err(EntropyCallbackError::new(-1))
        }
    }
}

impl core::fmt::Debug for EntropyCallbackDescriptor {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("EntropyCallbackDescriptor")
            .field("has_context", &(!self.context.is_null()))
            .field("has_fill", &self.fill.is_some())
            .finish()
    }
}

/// Failure reported by an entropy callback.
///
/// The raw status is diagnostic only. It is never parsed for control flow
/// beyond "non-zero means failure", and any non-zero value canonicalizes to
/// [`Status::Entropy`](crate::status::Status::Entropy): the entropy boundary
/// failed, whatever the platform called it.
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EntropyCallbackError {
    status: i32,
}

impl EntropyCallbackError {
    /// Creates an error from a callback's non-zero status.
    pub const fn new(status: i32) -> Self {
        Self { status }
    }

    /// Returns the raw callback status for diagnostics.
    pub const fn status(self) -> i32 {
        self.status
    }

    /// Returns the status as an unsigned diagnostic detail.
    ///
    /// Negative native codes are preserved bit-for-bit, matching how a C
    /// `uint32_t detail` field would carry them.
    pub const fn detail(self) -> u32 {
        u32::from_ne_bytes(self.status.to_ne_bytes())
    }

    /// Returns the canonical class, or `None` when the status is success.
    ///
    /// Every non-zero callback status maps to
    /// [`Status::Entropy`](crate::status::Status::Entropy): the entropy
    /// boundary failed, whatever the platform called it.
    pub const fn canonical(self) -> Option<crate::status::Status> {
        if self.status == ENTROPY_CALLBACK_OK {
            None
        } else {
            Some(crate::status::Status::Entropy)
        }
    }
}

impl core::fmt::Display for EntropyCallbackError {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            formatter,
            "entropy callback failed (status {})",
            self.status
        )
    }
}

impl core::error::Error for EntropyCallbackError {}
