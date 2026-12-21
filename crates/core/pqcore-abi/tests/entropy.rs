//! Entropy callback descriptor and error-classification tests.

use core::ffi::c_void;
use core::mem::{align_of, offset_of, size_of};

use pqcore_abi::{ENTROPY_CALLBACK_OK, EntropyCallbackDescriptor, EntropyCallbackError, Status};

unsafe extern "C" fn fill(context: *mut c_void, out: *mut u8, out_len: usize) -> i32 {
    let _ = context;
    let _ = out;
    let _ = out_len;
    ENTROPY_CALLBACK_OK
}

// REQ: PQC-FIPS-009
#[test]
fn descriptor_layout_is_two_pointers() {
    assert_eq!(
        size_of::<EntropyCallbackDescriptor>(),
        2 * size_of::<usize>()
    );
    assert_eq!(align_of::<EntropyCallbackDescriptor>(), align_of::<usize>());
    assert_eq!(offset_of!(EntropyCallbackDescriptor, context), 0);
    assert_eq!(
        offset_of!(EntropyCallbackDescriptor, fill),
        size_of::<usize>()
    );
}

// REQ: PQC-FIPS-009
#[test]
fn empty_descriptor_is_rejected_without_calling_anything() {
    let empty = EntropyCallbackDescriptor::empty();
    assert!(!empty.is_valid());
    assert!(empty.fill().is_none());
    assert!(empty.validate().is_err());
    if let Err(error) = empty.validate() {
        assert_eq!(error.status(), -1);
    }
}

// REQ: PQC-FIPS-009
#[test]
fn populated_descriptor_exposes_the_callback() {
    let descriptor = EntropyCallbackDescriptor::new(core::ptr::null_mut(), fill);
    assert!(descriptor.is_valid());
    assert!(descriptor.validate().is_ok());
    assert!(descriptor.context().is_null());
    assert!(descriptor.fill().is_some());
    let text = std::format!("{descriptor:?}");
    assert!(text.contains("has_fill: true"));
}

// REQ: PQC-FIPS-009
#[test]
fn callback_failures_classify_as_entropy_and_preserve_detail() {
    for status in [-1, -5, -18, 1, i32::MIN, i32::MAX] {
        let error = EntropyCallbackError::new(status);
        assert_eq!(error.status(), status);
        assert_eq!(error.detail(), u32::from_ne_bytes(status.to_ne_bytes()));
        assert_eq!(error.canonical(), Some(Status::Entropy));
        assert!(error.to_string().contains("entropy callback failed"));
    }
    let negative = EntropyCallbackError::new(-5);
    assert_eq!(negative.detail(), 0xFFFF_FFFB);
    assert_eq!(EntropyCallbackError::new(0).canonical(), None);
}
