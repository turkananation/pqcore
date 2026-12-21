//! ABI layout checks for the C boundary.
//!
//! These assertions mirror `tests/ffi_header_smoke.c` and the generated header
//! so a Rust-side layout change fails before a C consumer sees it.

use core::mem::{align_of, offset_of, size_of};

use pqcore_ffi::error::{
    PQCORE_AUTHENTICATION_FAILED, PQCORE_ENTROPY_FAILURE, PQCORE_INTEGRITY_FAILED, PQCORE_INTERNAL,
    PQCORE_INVALID_ARGUMENT, PQCORE_INVALID_LENGTH, PQCORE_INVALID_STATE, PQCORE_NOT_INITIALIZED,
    PQCORE_OK, PQCORE_OUT_OF_RANGE, PQCORE_OVERFLOW, PQCORE_SELF_TEST_FAILED, PQCORE_UNSUPPORTED,
    PqcoreError,
};
use pqcore_ffi::types::{
    PQCORE_ABI_VERSION, PQCORE_STATE_ERROR, PQCORE_STATE_OPERATIONAL, PQCORE_STATE_SELF_TESTING,
    PQCORE_STATE_UNINITIALIZED, PqcoreModule, PqcoreServiceOutput,
};

const _: () = assert!(size_of::<PqcoreError>() == 8);
const _: () = assert!(align_of::<PqcoreError>() == 4);
const _: () = assert!(offset_of!(PqcoreError, code) == 0);
const _: () = assert!(offset_of!(PqcoreError, detail) == 4);

const _: () = assert!(size_of::<PqcoreServiceOutput>() == 8);
const _: () = assert!(align_of::<PqcoreServiceOutput>() == 4);
const _: () = assert!(offset_of!(PqcoreServiceOutput, indicator) == 0);
const _: () = assert!(offset_of!(PqcoreServiceOutput, reserved) == 1);
const _: () = assert!(offset_of!(PqcoreServiceOutput, written) == 4);

const _: () = assert!(size_of::<PqcoreModule>() == 8);
const _: () = assert!(align_of::<PqcoreModule>() == 8);

// REQ: PQC-PORT-007
#[test]
fn abi_constants_are_stable_and_distinct() {
    assert_eq!(PQCORE_ABI_VERSION, 1);
    let codes = [
        PQCORE_OK,
        PQCORE_INVALID_ARGUMENT,
        PQCORE_INVALID_LENGTH,
        PQCORE_OUT_OF_RANGE,
        PQCORE_OVERFLOW,
        PQCORE_UNSUPPORTED,
        PQCORE_NOT_INITIALIZED,
        PQCORE_INVALID_STATE,
        PQCORE_SELF_TEST_FAILED,
        PQCORE_INTEGRITY_FAILED,
        PQCORE_ENTROPY_FAILURE,
        PQCORE_AUTHENTICATION_FAILED,
        PQCORE_INTERNAL,
    ];
    assert_eq!(codes.first().copied(), Some(0), "only success is zero");
    let mut sorted = codes;
    sorted.sort_unstable();
    assert!(
        sorted.windows(2).all(|pair| pair.first() != pair.get(1)),
        "status codes must be distinct"
    );

    assert_eq!(
        [
            PQCORE_STATE_UNINITIALIZED,
            PQCORE_STATE_SELF_TESTING,
            PQCORE_STATE_OPERATIONAL,
            PQCORE_STATE_ERROR,
        ],
        [0, 1, 2, 3]
    );
}
