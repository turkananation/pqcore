//! LMS/HSS verification entry points.
//!
//! Verification is the approved-software-service candidate (PQC-STH-002);
//! key generation and signing stay a non-approved development feature of
//! `pqcore-lms` and are deliberately not exported here. The encoded public key
//! and signature are parsed by the LMS crate itself, which is allocation-free
//! and panic-free.

use crate::error::{DETAIL_NULL_POINTER, PqcoreError};
use crate::ffi::{input_buffer_any, write_result};
use crate::handle::with_entry;
use crate::types::{PqcoreConstBuffer, PqcoreModule, PqcoreServiceOutput};

fn verify(
    handle: PqcoreModule,
    public_key: PqcoreConstBuffer,
    message: PqcoreConstBuffer,
    signature: PqcoreConstBuffer,
    service_out: *mut PqcoreServiceOutput,
    hss: bool,
) -> PqcoreError {
    if service_out.is_null() {
        return PqcoreError::invalid_argument(DETAIL_NULL_POINTER);
    }
    // SAFETY: the caller guarantees each buffer is valid for its length.
    let public_key = match unsafe { input_buffer_any(public_key) } {
        Ok(bytes) => bytes,
        Err(error) => return PqcoreError::from_error(error),
    };
    // SAFETY: as above.
    let message = match unsafe { input_buffer_any(message) } {
        Ok(bytes) => bytes,
        Err(error) => return PqcoreError::from_error(error),
    };
    // SAFETY: as above.
    let signature = match unsafe { input_buffer_any(signature) } {
        Ok(bytes) => bytes,
        Err(error) => return PqcoreError::from_error(error),
    };

    let result = with_entry(handle, |entry| {
        entry.module.operational()?;
        if hss {
            pqcore_lms::hss_verify(public_key, message, signature)
        } else {
            pqcore_lms::verify(public_key, message, signature)
        }
    });
    match result {
        Ok(()) => {
            let service = PqcoreServiceOutput {
                indicator: 0,
                reserved: [0; 3],
                written: 0,
            };
            // SAFETY: `service_out` is non-null and valid for one write.
            unsafe { write_result(Ok(service), service_out) }
        }
        Err(error) => PqcoreError::from_error(error),
    }
}

/// Verifies a single-level LMS signature over `message`.
///
/// `public_key` and `signature` are RFC 8554 encoded LMS values.
///
/// # Safety
///
/// Every descriptor must reference a live buffer of its stated length, and
/// `service_out` must be valid for one write.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pqcore_lms_verify(
    handle: PqcoreModule,
    public_key: PqcoreConstBuffer,
    message: PqcoreConstBuffer,
    signature: PqcoreConstBuffer,
    service_out: *mut PqcoreServiceOutput,
) -> PqcoreError {
    verify(handle, public_key, message, signature, service_out, false)
}

/// Verifies a multi-level HSS signature over `message`.
///
/// `public_key` and `signature` are RFC 8554 HSS encoded values.
///
/// # Safety
///
/// Every descriptor must reference a live buffer of its stated length, and
/// `service_out` must be valid for one write.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pqcore_hss_verify(
    handle: PqcoreModule,
    public_key: PqcoreConstBuffer,
    message: PqcoreConstBuffer,
    signature: PqcoreConstBuffer,
    service_out: *mut PqcoreServiceOutput,
) -> PqcoreError {
    verify(handle, public_key, message, signature, service_out, true)
}

/// Parses an HSS public key and returns its number of levels.
///
/// This is a pure parse: no module handle and no state are involved.
///
/// # Safety
///
/// `public_key` must be valid for `public_key_len` reads and `levels_out` must
/// be valid for one write.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pqcore_hss_public_key_levels(
    public_key: *const u8,
    public_key_len: u32,
    levels_out: *mut u32,
) -> PqcoreError {
    if levels_out.is_null() {
        return PqcoreError::invalid_argument(DETAIL_NULL_POINTER);
    }
    let length = match usize::try_from(public_key_len) {
        Ok(length) => length,
        Err(_) => return PqcoreError::invalid_argument(DETAIL_NULL_POINTER),
    };
    // SAFETY: the caller guarantees `public_key` validity; the helper checks null.
    let bytes = match unsafe { crate::ffi::input(public_key, length) } {
        Ok(bytes) => bytes,
        Err(error) => return PqcoreError::from_error(error),
    };
    let parsed = match pqcore_lms::hss::levels(bytes) {
        Ok(levels) => levels,
        Err(error) => return PqcoreError::from_error(error),
    };
    let levels = match u32::try_from(parsed) {
        Ok(levels) => levels,
        Err(_) => return PqcoreError::from_error(pqcore_types::Error::internal(0)),
    };
    // SAFETY: `levels_out` is non-null and valid for one write.
    unsafe { write_result(Ok(levels), levels_out) }
}
