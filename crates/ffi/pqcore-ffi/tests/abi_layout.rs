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
    PQCORE_ABI_VERSION, PQCORE_ENTROPY_CLASS_HARDWARE_TRNG, PQCORE_ENTROPY_CLASS_HYBRID,
    PQCORE_ENTROPY_CLASS_OS_CSPRNG, PQCORE_ENTROPY_CLASS_QRNG, PQCORE_ENTROPY_CLASS_TEST_MOCK,
    PQCORE_MLDSA44_PUBLIC_KEY_BYTES, PQCORE_MLDSA44_SECRET_KEY_BYTES,
    PQCORE_MLDSA44_SIGNATURE_BYTES, PQCORE_MLDSA65_PUBLIC_KEY_BYTES,
    PQCORE_MLDSA65_SECRET_KEY_BYTES, PQCORE_MLDSA65_SIGNATURE_BYTES,
    PQCORE_MLDSA87_PUBLIC_KEY_BYTES, PQCORE_MLDSA87_SECRET_KEY_BYTES,
    PQCORE_MLDSA87_SIGNATURE_BYTES, PQCORE_MLKEM_SHARED_SECRET_BYTES,
    PQCORE_MLKEM512_CIPHERTEXT_BYTES, PQCORE_MLKEM512_DECAPSULATION_KEY_BYTES,
    PQCORE_MLKEM512_ENCAPSULATION_KEY_BYTES, PQCORE_MLKEM768_CIPHERTEXT_BYTES,
    PQCORE_MLKEM768_DECAPSULATION_KEY_BYTES, PQCORE_MLKEM768_ENCAPSULATION_KEY_BYTES,
    PQCORE_MLKEM1024_CIPHERTEXT_BYTES, PQCORE_MLKEM1024_DECAPSULATION_KEY_BYTES,
    PQCORE_MLKEM1024_ENCAPSULATION_KEY_BYTES, PQCORE_STATE_ERROR, PQCORE_STATE_OPERATIONAL,
    PQCORE_STATE_SELF_TESTING, PQCORE_STATE_UNINITIALIZED, PqcoreBuffer, PqcoreConstBuffer,
    PqcoreModule, PqcoreServiceOutput,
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

const _: () = assert!(size_of::<PqcoreBuffer>() == size_of::<usize>().saturating_add(8));
const _: () = assert!(align_of::<PqcoreBuffer>() == align_of::<usize>());
const _: () = assert!(offset_of!(PqcoreBuffer, data) == 0);
const _: () = assert!(offset_of!(PqcoreBuffer, len) == size_of::<usize>());
const _: () = assert!(offset_of!(PqcoreBuffer, reserved) == size_of::<usize>().saturating_add(4));

const _: () = assert!(size_of::<PqcoreConstBuffer>() == size_of::<usize>().saturating_add(8));
const _: () = assert!(align_of::<PqcoreConstBuffer>() == align_of::<usize>());
const _: () = assert!(offset_of!(PqcoreConstBuffer, data) == 0);
const _: () = assert!(offset_of!(PqcoreConstBuffer, len) == size_of::<usize>());
const _: () =
    assert!(offset_of!(PqcoreConstBuffer, reserved) == size_of::<usize>().saturating_add(4));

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

// REQ: PQC-PORT-007
#[test]
fn exported_algorithm_lengths_match_the_parameter_sets() {
    assert_eq!(PQCORE_MLKEM512_ENCAPSULATION_KEY_BYTES, 800);
    assert_eq!(PQCORE_MLKEM512_DECAPSULATION_KEY_BYTES, 1632);
    assert_eq!(PQCORE_MLKEM512_CIPHERTEXT_BYTES, 768);
    assert_eq!(PQCORE_MLKEM768_ENCAPSULATION_KEY_BYTES, 1184);
    assert_eq!(PQCORE_MLKEM768_DECAPSULATION_KEY_BYTES, 2400);
    assert_eq!(PQCORE_MLKEM768_CIPHERTEXT_BYTES, 1088);
    assert_eq!(PQCORE_MLKEM1024_ENCAPSULATION_KEY_BYTES, 1568);
    assert_eq!(PQCORE_MLKEM1024_DECAPSULATION_KEY_BYTES, 3168);
    assert_eq!(PQCORE_MLKEM1024_CIPHERTEXT_BYTES, 1568);
    assert_eq!(PQCORE_MLKEM_SHARED_SECRET_BYTES, 32);
    assert_eq!(PQCORE_MLDSA44_PUBLIC_KEY_BYTES, 1312);
    assert_eq!(PQCORE_MLDSA44_SECRET_KEY_BYTES, 2560);
    assert_eq!(PQCORE_MLDSA44_SIGNATURE_BYTES, 2420);
    assert_eq!(PQCORE_MLDSA65_PUBLIC_KEY_BYTES, 1952);
    assert_eq!(PQCORE_MLDSA65_SECRET_KEY_BYTES, 4032);
    assert_eq!(PQCORE_MLDSA65_SIGNATURE_BYTES, 3309);
    assert_eq!(PQCORE_MLDSA87_PUBLIC_KEY_BYTES, 2592);
    assert_eq!(PQCORE_MLDSA87_SECRET_KEY_BYTES, 4896);
    assert_eq!(PQCORE_MLDSA87_SIGNATURE_BYTES, 4627);
}

// REQ: PQC-FIPS-009
#[test]
fn entropy_class_values_are_distinct() {
    let classes = [
        PQCORE_ENTROPY_CLASS_OS_CSPRNG,
        PQCORE_ENTROPY_CLASS_HARDWARE_TRNG,
        PQCORE_ENTROPY_CLASS_QRNG,
        PQCORE_ENTROPY_CLASS_HYBRID,
        PQCORE_ENTROPY_CLASS_TEST_MOCK,
    ];
    for (position, value) in classes.iter().enumerate() {
        for other in classes.iter().skip(position.saturating_add(1)) {
            assert_ne!(value, other);
        }
    }
}
