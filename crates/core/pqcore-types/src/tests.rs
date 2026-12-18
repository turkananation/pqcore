//! Unit tests for the shared types.

use crate::alg_id::AlgId;
use crate::error::{Error, ErrorCode};
use crate::indicator::ServiceIndicator;
use crate::params::ParameterSet;

// REQ: PQC-RES-002
#[test]
fn error_statuses_roundtrip() {
    let codes = [
        ErrorCode::Ok,
        ErrorCode::InvalidArgument,
        ErrorCode::InvalidLength,
        ErrorCode::OutOfRange,
        ErrorCode::Overflow,
        ErrorCode::Unsupported,
        ErrorCode::NotInitialized,
        ErrorCode::InvalidState,
        ErrorCode::SelfTestFailed,
        ErrorCode::IntegrityFailed,
        ErrorCode::EntropyFailure,
        ErrorCode::AuthenticationFailed,
        ErrorCode::Internal,
    ];
    for code in codes {
        assert_eq!(ErrorCode::from_status(code.status()), Some(code));
    }
    assert_eq!(ErrorCode::from_status(77), None);
}

// REQ: PQC-RES-002
#[test]
fn error_layout_is_stable() {
    assert_eq!(core::mem::size_of::<Error>(), 8);
    assert_eq!(core::mem::align_of::<Error>(), 4);
    assert_eq!(core::mem::offset_of!(Error, code), 0);
    assert_eq!(core::mem::offset_of!(Error, detail), 4);

    let error = Error::new(ErrorCode::InvalidArgument, 0x2A);
    assert_eq!(error.code(), ErrorCode::InvalidArgument);
    assert_eq!(error.detail(), 0x2A);
    assert_eq!(error.status(), -1);
    assert!(!error.is_ok());
    assert!(Error::new(ErrorCode::Ok, 0).is_ok());
}

// REQ: PQC-RES-002
#[test]
fn algorithm_ids_are_nonzero() {
    assert!(AlgId::new(0).is_err());
    assert_eq!(AlgId::new(7).map(|id| id.raw()), Ok(7));
    assert_eq!(AlgId::from_registry(9).raw(), 9);
}

// REQ: PQC-RES-002
#[test]
fn service_indicators_expose_their_state() {
    assert!(ServiceIndicator::Approved.is_approved());
    assert!(!ServiceIndicator::NonApproved.is_approved());
    assert_eq!(ServiceIndicator::Approved.raw(), 0);
    assert_eq!(ServiceIndicator::NonApproved.raw(), 1);
}

struct TestParams;

impl ParameterSet for TestParams {
    const ALG_ID: AlgId = AlgId::from_registry(1);
    const NAME: &'static str = "TEST";
    const SECURITY_CATEGORY: u8 = 1;
    const PUBLIC_KEY_BYTES: usize = 32;
    const SECRET_KEY_BYTES: usize = 64;
}

// REQ: PQC-RES-002
#[test]
fn parameter_sets_expose_metadata() {
    assert_eq!(TestParams::ALG_ID.raw(), 1);
    assert_eq!(TestParams::NAME, "TEST");
    assert_eq!(TestParams::PUBLIC_KEY_BYTES, 32);
    assert_eq!(TestParams::SECRET_KEY_BYTES, 64);
}
