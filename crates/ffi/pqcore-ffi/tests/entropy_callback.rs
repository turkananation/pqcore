//! Entropy callback contract exercised against the `pqcore-entropy` adapters.

use core::ffi::c_void;
use core::sync::atomic::{AtomicUsize, Ordering};

use pqcore_abi::{ENTROPY_CALLBACK_OK, EntropyCallbackDescriptor, EntropyFillFn};
use pqcore_entropy::{CheckedEntropy, HealthTestConfig};
use pqcore_ffi::entropy::CallbackEntropy;
use pqcore_types::Result;
use pqcore_types::traits::Entropy;

const PERSONALIZATION: &[u8] = b"pqcore-ffi-entropy-test";

unsafe extern "C" fn lcg_fill(context: *mut c_void, out: *mut u8, out_len: usize) -> i32 {
    // SAFETY: the test passes a pointer to a live `u32` for the call duration.
    let state = unsafe { &mut *context.cast::<u32>() };
    // SAFETY: the adapter guarantees `out` is valid for `out_len` writes.
    let buffer = unsafe { core::slice::from_raw_parts_mut(out, out_len) };
    for slot in buffer.iter_mut() {
        *state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        *slot = u8::try_from(state.wrapping_shr(16) & 0xFF).unwrap_or_default();
    }
    ENTROPY_CALLBACK_OK
}

unsafe extern "C" fn failing_fill(context: *mut c_void, out: *mut u8, out_len: usize) -> i32 {
    // SAFETY: the test passes a pointer to a live `AtomicUsize`.
    let calls = unsafe { &*context.cast::<AtomicUsize>() };
    calls.fetch_add(1, Ordering::SeqCst);
    // SAFETY: the adapter guarantees `out` is valid for `out_len` writes.
    let buffer = unsafe { core::slice::from_raw_parts_mut(out, out_len) };
    buffer.fill(0xA5);
    // Any non-zero value is a failure; -5 is a real native code from the
    // surveyed ABIs and must not be parsed for control flow.
    -5
}

fn callback_source(context: *mut c_void, fill: EntropyFillFn) -> Result<CallbackEntropy> {
    let descriptor = EntropyCallbackDescriptor::new(context, fill);
    // SAFETY: every caller supplies a live context and a callback that honors
    // the pqcore-abi contract, and both outlive the returned source.
    unsafe { CallbackEntropy::new(descriptor) }
}

// REQ: PQC-FIPS-009
#[test]
fn checked_adapter_accepts_a_healthy_callback() -> Result<()> {
    let mut state = 0x1234_5678_u32;
    let source = callback_source(core::ptr::addr_of_mut!(state).cast(), lcg_fill)?;
    let mut checked = CheckedEntropy::new(source, HealthTestConfig::default(), PERSONALIZATION)?;
    let mut out = [0_u8; 64];
    checked.fill(&mut out)?;
    assert!(checked.started());
    assert!(!checked.latched());
    assert!(out.iter().any(|byte| *byte != 0));
    Ok(())
}

// REQ: PQC-FIPS-009
#[test]
fn failing_callback_zeroizes_outputs_and_latches() -> Result<()> {
    let calls = AtomicUsize::new(0);
    let context = core::ptr::addr_of!(calls).cast_mut().cast();
    let source = callback_source(context, failing_fill)?;
    let mut checked = CheckedEntropy::new(source, HealthTestConfig::default(), PERSONALIZATION)?;

    let mut out = [0xFF_u8; 64];
    assert!(checked.fill(&mut out).is_err());
    assert!(out.iter().all(|byte| *byte == 0), "failure must scrub");
    assert!(checked.latched());
    let after_failure = calls.load(Ordering::SeqCst);
    assert!(after_failure > 0);

    let mut again = [0xFF_u8; 64];
    assert!(checked.fill(&mut again).is_err());
    assert!(again.iter().all(|byte| *byte == 0));
    assert_eq!(
        calls.load(Ordering::SeqCst),
        after_failure,
        "a latched adapter must not call the source again"
    );
    Ok(())
}

// REQ: PQC-FIPS-009
#[test]
fn direct_callback_source_zeroizes_on_failure() -> Result<()> {
    let calls = AtomicUsize::new(0);
    let context = core::ptr::addr_of!(calls).cast_mut().cast();
    let mut source = callback_source(context, failing_fill)?;
    let mut out = [0xFF_u8; 32];
    assert!(source.fill(&mut out).is_err());
    assert!(out.iter().all(|byte| *byte == 0));
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    Ok(())
}

// REQ: PQC-FIPS-009
#[test]
fn empty_descriptor_is_rejected_before_any_call() {
    // SAFETY: an empty descriptor carries no callback and no context, so no
    // pointer is ever dereferenced; construction rejects it.
    let result = unsafe { CallbackEntropy::new(EntropyCallbackDescriptor::empty()) };
    assert!(result.is_err());
}

// REQ: PQC-FIPS-009
#[test]
fn empty_request_does_not_call_the_callback() -> Result<()> {
    let calls = AtomicUsize::new(0);
    let context = core::ptr::addr_of!(calls).cast_mut().cast();
    let mut source = callback_source(context, failing_fill)?;
    let mut empty = [];
    source.fill(&mut empty)?;
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    Ok(())
}
