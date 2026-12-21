//! Table-driven tests for the canonical status registry.

use pqcore_abi::status::{
    Host, NativeStatus, PQCORE_NATIVE_STATUS, PQFORGE_HAL_NATIVE_STATUS, PQFOUNDRY_NATIVE_STATUS,
    PQVERIFY_NATIVE_STATUS, Status, canon_from_host, from_pqcore, from_pqforge_hal, from_pqfoundry,
    from_pqverify,
};

const ALL_TABLES: &[(Host, &[NativeStatus])] = &[
    (Host::Pqcore, PQCORE_NATIVE_STATUS),
    (Host::Pqverify, PQVERIFY_NATIVE_STATUS),
    (Host::PqforgeHal, PQFORGE_HAL_NATIVE_STATUS),
    (Host::Pqfoundry, PQFOUNDRY_NATIVE_STATUS),
];

// REQ: PQC-PORT-007
#[test]
fn every_native_code_maps_to_exactly_one_canonical_class() {
    for (host, table) in ALL_TABLES {
        assert!(!table.is_empty());
        for row in *table {
            assert_eq!(row.host, *host);
            assert_eq!(
                canon_from_host(*host, row.native),
                Some(row.canonical),
                "{} {}",
                host.name(),
                row.native
            );
            assert_eq!(row.canonical.is_ok(), row.native == 0);
        }
        for (position, row) in table.iter().enumerate() {
            for other in table.iter().skip(position.saturating_add(1)) {
                assert_ne!(row.native, other.native, "duplicate native code");
            }
        }
    }
}

// REQ: PQC-PORT-007
#[test]
fn per_host_functions_agree_with_the_tables() {
    for row in PQCORE_NATIVE_STATUS {
        assert_eq!(from_pqcore(row.native), Some(row.canonical));
    }
    for row in PQVERIFY_NATIVE_STATUS {
        assert_eq!(from_pqverify(row.native), Some(row.canonical));
    }
    for row in PQFORGE_HAL_NATIVE_STATUS {
        assert_eq!(from_pqforge_hal(row.native), Some(row.canonical));
    }
    for row in PQFOUNDRY_NATIVE_STATUS {
        assert_eq!(from_pqfoundry(row.native), Some(row.canonical));
    }
}

// REQ: PQC-PORT-007
#[test]
fn unknown_native_codes_are_rejected() {
    assert_eq!(from_pqcore(-13), None);
    assert_eq!(from_pqcore(1), None);
    assert_eq!(from_pqcore(i32::MIN), None);
    assert_eq!(from_pqverify(-3), None);
    assert_eq!(from_pqverify(-8), None);
    assert_eq!(from_pqforge_hal(-7), None);
    assert_eq!(from_pqforge_hal(-3), None);
    assert_eq!(from_pqfoundry(-3), None);
    assert_eq!(from_pqfoundry(-14), None);
}

// REQ: PQC-PORT-007
#[test]
fn colliding_numbers_have_different_meanings() {
    // The whole reason for semantic mapping: these numbers collide.
    assert_eq!(from_pqcore(-5), Some(Status::Unsupported));
    assert_eq!(from_pqverify(-5), Some(Status::Range));
    assert_eq!(from_pqforge_hal(-5), Some(Status::Range));
    assert_eq!(from_pqfoundry(-5), Some(Status::Range));

    assert_eq!(from_pqcore(-7), Some(Status::InvalidState));
    assert_eq!(from_pqverify(-7), Some(Status::Exhausted));
    assert_eq!(from_pqfoundry(-7), Some(Status::Unauthenticated));
    assert_eq!(from_pqforge_hal(-7), None);
}

// REQ: PQC-PORT-007
#[test]
fn only_zero_is_success_in_every_abi() {
    for (host, table) in ALL_TABLES {
        for row in *table {
            assert_eq!(row.native == 0, row.canonical == Status::Ok);
            if row.native != 0 {
                assert!(row.native < 0, "{} uses a positive code", host.name());
            }
        }
    }
}

// REQ: PQC-PORT-007
#[test]
fn canonical_names_are_distinct() {
    let statuses = [
        Status::Ok,
        Status::InvalidArgument,
        Status::InvalidState,
        Status::Length,
        Status::Range,
        Status::Overflow,
        Status::Unsupported,
        Status::Unauthenticated,
        Status::Replay,
        Status::Rollback,
        Status::Policy,
        Status::Exhausted,
        Status::Interrupted,
        Status::Entropy,
        Status::SelfTest,
        Status::Integrity,
        Status::Internal,
    ];
    for (position, status) in statuses.iter().enumerate() {
        assert!(!status.name().is_empty());
        for other in statuses.iter().skip(position.saturating_add(1)) {
            assert_ne!(status.name(), other.name());
            assert_ne!(status.value(), other.value());
        }
    }
}
