//! RustCrypto bidirectional interoperability tests.
//!
//! These run in the host-only interop workspace:
//!
//! ```text
//! cargo test --release --test rustcrypto
//! ```

use pqcore_interop::{Matrix, rustcrypto};

fn assert_clean(matrix: &Matrix) {
    for row in matrix.rows() {
        if let pqcore_interop::Status::Fail(detail) = &row.status {
            panic!(
                "{} {} {} {}: {}",
                row.implementation, row.algorithm, row.parameter_set, row.direction, detail
            );
        }
    }
}

#[test]
fn mlkem_bidirectional() {
    let mut matrix = Matrix::new();
    rustcrypto::run_mlkem(&mut matrix);
    println!("{}", matrix.to_markdown());
    assert!(matrix.count("PASS") > 0, "no ML-KEM cases ran");
    assert_clean(&matrix);
}

#[test]
fn mldsa_bidirectional() {
    let mut matrix = Matrix::new();
    rustcrypto::run_mldsa(&mut matrix);
    println!("{}", matrix.to_markdown());
    assert!(matrix.count("PASS") > 0, "no ML-DSA cases ran");
    assert_clean(&matrix);
}

#[test]
fn slhdsa_bidirectional_fast_sets() {
    pqcore_interop::with_large_stack(|| {
        let slow = std::env::var_os("PQCORE_INTEROP_SLOW").is_some();
        let mut matrix = Matrix::new();
        rustcrypto::run_slhdsa(&mut matrix, slow);
        println!("{}", matrix.to_markdown());
        assert!(matrix.count("PASS") > 0, "no SLH-DSA cases ran");
        assert_clean(&matrix);
    });
}
