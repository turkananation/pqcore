//! ML-DSA ACVP corpus tests.

use pqcore_vectors::mldsa::{
    MLDSA_FILE_HASHES, run_acvp_corpus, run_acvp_keygen, run_acvp_siggen, run_acvp_sigver,
    verify_corpus_hashes,
};

// REQ: PQC-VER-003
#[test]
fn mldsa_corpus_hashes_match_pins() -> pqcore_types::Result<()> {
    assert_eq!(verify_corpus_hashes()?, MLDSA_FILE_HASHES.len());
    Ok(())
}

// REQ: PQC-ALG-002
#[test]
fn mldsa_acvp_keygen_matches() -> pqcore_types::Result<()> {
    assert_eq!(run_acvp_keygen()?, 75);
    Ok(())
}

// REQ: PQC-ALG-002
#[test]
fn mldsa_acvp_siggen_matches() -> pqcore_types::Result<()> {
    assert_eq!(run_acvp_siggen()?, 360);
    Ok(())
}

// REQ: PQC-ALG-002
#[test]
fn mldsa_acvp_sigver_matches() -> pqcore_types::Result<()> {
    assert_eq!(run_acvp_sigver()?, 180);
    Ok(())
}

// REQ: PQC-ALG-002
#[test]
fn mldsa_acvp_corpus_matches() -> pqcore_types::Result<()> {
    let report = run_acvp_corpus()?;
    assert_eq!(report.keygen, 75);
    assert_eq!(report.siggen, 360);
    assert_eq!(report.sigver, 180);
    assert_eq!(report.total(), 615);
    Ok(())
}

// REQ: PQC-VER-004
#[test]
fn mldsa_wycheproof_hashes_match_pins() -> pqcore_types::Result<()> {
    assert_eq!(
        pqcore_vectors::mldsa::verify_wycheproof_hashes()?,
        pqcore_vectors::mldsa::WYCHEPROOF_MLDSA_FILE_HASHES.len()
    );
    Ok(())
}

// REQ: PQC-VER-004
#[test]
fn mldsa_wycheproof_corpus_matches() -> pqcore_types::Result<()> {
    let report = pqcore_vectors::mldsa::run_wycheproof_corpus()?;
    assert_eq!(report.sign_seed, 284);
    assert_eq!(report.sign_noseed, 217);
    assert_eq!(report.verify, 595);
    assert_eq!(report.rejected_shape, 42);
    assert_eq!(report.total(), 1138);
    Ok(())
}
