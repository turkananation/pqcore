//! Layout and version checks for the shared ABI.

use core::mem::{align_of, size_of};

use pqcore_abi::{
    ABI_VERSION, AbiError, Compatibility, KeyClass, KeyHandle, Status, check_compatibility,
};

// REQ: PQC-PORT-007
#[test]
fn key_handle_layout_is_a_u32() {
    assert_eq!(size_of::<KeyHandle>(), 4);
    assert_eq!(align_of::<KeyHandle>(), 4);
    assert_eq!(
        KeyHandle::SLOT_BITS + KeyHandle::GENERATION_BITS + KeyHandle::CLASS_BITS,
        32
    );
}

// REQ: PQC-PORT-007
#[test]
fn key_handle_fields_round_trip() -> Result<(), AbiError> {
    let handle = KeyHandle::new(KeyClass::MlKem, 1, 0x1234)?;
    assert_eq!(handle.raw(), 0x0101_1234);
    assert_eq!(handle.class(), KeyClass::MlKem);
    assert_eq!(handle.generation(), 1);
    assert_eq!(handle.slot(), 0x1234);
    assert_eq!(KeyHandle::from_raw(handle.raw()), Ok(handle));
    assert!(!handle.is_none());
    Ok(())
}

// REQ: PQC-PORT-007
#[test]
fn key_handle_zero_is_the_only_none() -> Result<(), AbiError> {
    assert_eq!(KeyHandle::NONE.raw(), 0);
    assert!(KeyHandle::NONE.is_none());
    assert_eq!(KeyHandle::NONE.class(), KeyClass::None);
    assert_eq!(KeyHandle::from_raw(0), Ok(KeyHandle::NONE));

    let lowest = KeyHandle::new(KeyClass::MlKem, 1, 0)?;
    assert!(!lowest.is_none());
    assert_eq!(lowest.raw(), 0x0101_0000);
    Ok(())
}

// REQ: PQC-PORT-007
#[test]
fn key_handle_rejects_invalid_encodings() {
    assert!(KeyHandle::new(KeyClass::None, 1, 7).is_err());
    assert!(KeyHandle::new(KeyClass::MlDsa, 0, 7).is_err());
    assert!(KeyHandle::from_raw(0x0100_0007).is_err(), "generation zero");
    assert!(KeyHandle::from_raw(0x0A00_0007).is_err(), "unknown class");
    assert!(KeyHandle::from_raw(0x0000_0007).is_err(), "class zero");
}

// REQ: PQC-PORT-007
#[test]
fn every_known_class_encodes_distinctly() -> Result<(), AbiError> {
    let classes = [
        KeyClass::MlKem,
        KeyClass::MlDsa,
        KeyClass::SlhDsa,
        KeyClass::Lms,
        KeyClass::Xmss,
        KeyClass::Hqc,
        KeyClass::FnDsa,
        KeyClass::Provisioning,
        KeyClass::Attestation,
    ];
    let mut seen = [0_u32; 9];
    for (slot, class) in seen.iter_mut().zip(classes.iter()) {
        let handle = KeyHandle::new(*class, 1, 1)?;
        *slot = handle.raw();
        assert_eq!(KeyClass::from_raw(class.raw()), Some(*class));
    }
    for (position, value) in seen.iter().enumerate() {
        for other in seen.iter().skip(position.saturating_add(1)) {
            assert_ne!(value, other);
        }
    }
    Ok(())
}

// REQ: PQC-PORT-007
#[test]
fn abi_version_has_an_exact_compatibility_rule() {
    assert_eq!(ABI_VERSION, 1);
    assert_eq!(check_compatibility(ABI_VERSION), Compatibility::Compatible);
    assert!(check_compatibility(ABI_VERSION).is_compatible());
    assert_eq!(check_compatibility(0), Compatibility::Incompatible);
    assert_eq!(check_compatibility(2), Compatibility::Incompatible);
}

// REQ: PQC-PORT-007
#[test]
fn canonical_status_values_are_stable() {
    let expected = [
        (Status::Ok, 0),
        (Status::InvalidArgument, 1),
        (Status::InvalidState, 2),
        (Status::Length, 3),
        (Status::Range, 4),
        (Status::Overflow, 5),
        (Status::Unsupported, 6),
        (Status::Unauthenticated, 7),
        (Status::Replay, 8),
        (Status::Rollback, 9),
        (Status::Policy, 10),
        (Status::Exhausted, 11),
        (Status::Interrupted, 12),
        (Status::Entropy, 13),
        (Status::SelfTest, 14),
        (Status::Integrity, 15),
        (Status::Internal, 16),
    ];
    for (status, value) in expected {
        assert_eq!(status.value(), value);
        assert_eq!(Status::from_value(value), Some(status));
        assert_eq!(status.is_ok(), value == 0);
        assert_eq!(status.is_failure(), value != 0);
    }
    assert_eq!(Status::from_value(-1), None);
    assert_eq!(Status::from_value(17), None);
}
