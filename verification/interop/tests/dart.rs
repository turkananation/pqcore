//! Dart `pqcrypto` bidirectional interoperability tests.
//!
//! When the Dart SDK or the sibling package checkout is absent, each test
//! records the exact reason and passes rather than claiming a result. Run with
//!
//! ```text
//! cargo test --release --test dart -- --nocapture
//! ```

use pqcore_interop::{Matrix, Status, dart, with_large_stack};

fn assert_clean(matrix: &Matrix) {
    for row in matrix.rows() {
        if let Status::Fail(detail) = &row.status {
            panic!(
                "{} {} {} {}: {}",
                row.implementation, row.algorithm, row.parameter_set, row.direction, detail
            );
        }
    }
}

fn run(family: impl FnOnce(&mut Matrix, &mut dart::DartPeer) + Send + 'static) {
    with_large_stack(move || {
        let availability = dart::detect();
        let mut matrix = Matrix::new();
        let mut peer = match dart::DartPeer::start() {
            Ok(peer) => peer,
            Err(reason) => {
                dart::record_unavailable(&mut matrix, &reason);
                println!(
                    "Dart peer unavailable ({}); recorded, not executed",
                    availability.reason
                );
                assert_eq!(matrix.count("UNAVAILABLE"), 3);
                return;
            }
        };
        println!("Dart peer: {}", peer.version());
        family(&mut matrix, &mut peer);
        println!("{}", matrix.to_markdown());
        assert!(matrix.count("PASS") > 0, "no Dart cases ran");
        assert_clean(&matrix);
    });
}

#[test]
fn dart_mlkem_bidirectional() {
    run(dart::run_mlkem);
}

#[test]
fn dart_mldsa_bidirectional() {
    run(dart::run_mldsa);
}

#[test]
fn dart_slhdsa_bidirectional() {
    run(move |matrix, peer| {
        let slow = std::env::var_os("PQCORE_INTEROP_SLOW").is_some();
        dart::run_slhdsa(matrix, peer, slow);
    });
}
