//! SLH-DSA ACVP corpus tests.
//!
//! These three tests are the full NIST ACVP SLH-DSA corpus (1,248 cases over
//! all twelve parameter sets): 120 keyGen, 624 sigGen, and 504 sigVer cases.
//! Each operation is executed exactly once.
//!
//! The tests are independent and pure, so run them concurrently:
//!
//! ```bash
//! cargo test --release -p pqcore-vectors --test slhdsa --offline -- --test-threads=4
//! ```
//!
//! The harness also shards each operation across
//! `std::thread::available_parallelism()` workers, so a single test already
//! uses the available cores. `--release` is recommended because the slow
//! parameter sets are expensive in a debug build. Optionally,
//! `RUSTFLAGS="-C target-cpu=native"` and LTO can shorten the run further, at
//! the cost of reproducibility, so they are not enabled by default.
//!
//! Passing these vectors is not ACVP certification or FIPS validation.

use pqcore_vectors::slhdsa::{
    SLHDSA_FILE_HASHES, run_acvp_keygen, run_acvp_siggen, run_acvp_sigver, verify_corpus_hashes,
};

// REQ: PQC-VER-003
#[test]
fn slhdsa_corpus_hashes_match_pins() -> pqcore_types::Result<()> {
    assert_eq!(verify_corpus_hashes()?, SLHDSA_FILE_HASHES.len());
    Ok(())
}

// REQ: PQC-ALG-003
#[test]
#[ignore = "slow full corpus: runs in the ignored-tests release job"]
fn slhdsa_acvp_keygen_matches() -> pqcore_types::Result<()> {
    assert_eq!(run_acvp_keygen()?, 120);
    Ok(())
}

// REQ: PQC-ALG-003
#[test]
#[ignore = "slow full corpus: runs in the ignored-tests release job"]
fn slhdsa_acvp_siggen_matches() -> pqcore_types::Result<()> {
    assert_eq!(run_acvp_siggen()?, 624);
    Ok(())
}

// REQ: PQC-ALG-003
#[test]
#[ignore = "slow full corpus: runs in the ignored-tests release job"]
fn slhdsa_acvp_sigver_matches() -> pqcore_types::Result<()> {
    assert_eq!(run_acvp_sigver()?, 504);
    Ok(())
}
