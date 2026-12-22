//! Native provider detection tests.
//!
//! These never require a native PQ library: they assert that every probed peer
//! is reported with an exact reason, and that absence is recorded as
//! `UNAVAILABLE` instead of being silently skipped.

use pqcore_interop::{Matrix, Status, native};

#[test]
fn every_native_peer_is_reported_with_a_reason() {
    let peers = native::detect();
    let names: Vec<&str> = peers.iter().map(|peer| peer.name).collect();
    for expected in [
        "OpenSSL",
        "BoringSSL",
        "AWS-LC",
        "wolfSSL/wolfCrypt",
        "liboqs",
    ] {
        assert!(names.contains(&expected), "missing probe for {expected}");
    }
    for peer in &peers {
        assert!(!peer.reason.is_empty(), "{} has an empty reason", peer.name);
        if peer.available {
            assert!(
                !peer.algorithms.is_empty(),
                "{} claims availability without an algorithm",
                peer.name
            );
        }
    }

    let mut matrix = Matrix::new();
    native::record_availability(&mut matrix, &peers);
    // One row is written per peer and algorithm family, so the expected count
    // is the sum of the per-peer algorithm probes, not the number of peers.
    let expected_rows: usize = peers.iter().map(|peer| peer.algorithms.len()).sum();
    assert_eq!(matrix.rows().len(), expected_rows);
    for row in matrix.rows() {
        assert!(matches!(row.status, Status::Unavailable(_)));
    }
}
