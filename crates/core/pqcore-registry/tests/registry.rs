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
fn approval_status_matches_committed_evidence() {
    let mut approved = 0_usize;
    for entry in ALGORITHMS {
        if entry.approval == ApprovalStatus::Approved {
            assert!(
                !entry.evidence.is_empty(),
                "approved row {} must cite evidence",
                entry.id
            );
            assert!(entry.is_approved());
            approved += 1;
        } else {
            assert_eq!(entry.approval, ApprovalStatus::Draft);
            assert!(!entry.is_approved());
            assert!(entry.evidence.is_empty());
            assert_eq!(
                entry.cavp_cert, "",
                "{} must not claim a CAVP cert",
                entry.id
            );
        }
    }
    assert_eq!(approved_count(), approved);
    assert_eq!(approved_count(), 35);

    // Experimental parameter sets remain draft until evidence is committed.
    let mut drafts: Vec<&str> = ALGORITHMS
        .iter()
        .filter(|entry| entry.approval == ApprovalStatus::Draft)
        .map(|entry| entry.id)
        .collect();
    drafts.sort_unstable();
    assert_eq!(
        drafts,
        ["FN-DSA-1024", "FN-DSA-512", "HQC-128", "HQC-192", "HQC-256"]
    );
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
