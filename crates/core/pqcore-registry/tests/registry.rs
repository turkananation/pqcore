//! Registry table tests.

use std::vec::Vec;

use pqcore_registry::{
    ALGORITHMS, AlgorithmKind, ApprovalStatus, approved_count, find, find_by_id, is_approved,
};
use pqcore_types::AlgId;

// REQ: PQC-REG-001
#[test]
fn registry_rows_are_nonempty_and_unique() {
    assert!(!ALGORITHMS.is_empty());
    let mut ids: Vec<&str> = Vec::new();
    let mut numbers: Vec<u16> = Vec::new();
    for entry in ALGORITHMS {
        assert!(!ids.contains(&entry.id));
        assert!(!numbers.contains(&entry.algorithm_id.raw()));
        ids.push(entry.id);
        numbers.push(entry.algorithm_id.raw());
    }
}

// REQ: PQC-REG-001
#[test]
fn lookups_find_registered_rows() {
    let first = match ALGORITHMS.first() {
        Some(entry) => entry,
        None => return,
    };
    assert_eq!(find(first.id), Some(first));
    assert_eq!(find_by_id(first.algorithm_id), Some(first));
    assert_eq!(find("does-not-exist"), None);
    assert!(!is_approved(AlgId::from_registry(u16::MAX)));
}

// REQ: PQC-REG-001
#[test]
fn every_row_is_draft_until_evidence_exists() {
    assert_eq!(approved_count(), 0);
    for entry in ALGORITHMS {
        assert_eq!(entry.approval, ApprovalStatus::Draft);
        assert!(!entry.is_approved());
        assert!(entry.evidence.is_empty());
        assert_eq!(entry.cavp_cert, "");
    }
}

// REQ: PQC-REG-001
#[test]
fn kinds_expose_their_names() {
    assert_eq!(AlgorithmKind::Kem.name(), "kem");
    assert_eq!(AlgorithmKind::Signature.name(), "signature");
    assert_eq!(
        AlgorithmKind::StatefulSignature.name(),
        "stateful-signature"
    );
    assert_eq!(AlgorithmKind::Hash.name(), "hash");
    assert_eq!(AlgorithmKind::Mac.name(), "mac");
    assert_eq!(AlgorithmKind::Xof.name(), "xof");
    assert_eq!(AlgorithmKind::Drbg.name(), "drbg");
}
