//! ML-KEM KAT and ACVP corpus tests.

use pqcore_vectors::mlkem::{
    MLKEM_FILE_HASHES, run_acvp_corpus, run_acvp_encapdecap, run_acvp_keygen, run_kat_corpus,
    verify_corpus_hashes,
};

// REQ: PQC-VER-003
#[test]
fn mlkem_corpus_hashes_match_pins() -> pqcore_types::Result<()> {
    assert_eq!(verify_corpus_hashes()?, MLKEM_FILE_HASHES.len());
    Ok(())
}

// REQ: PQC-ALG-001
#[test]
fn mlkem_dart_kat_corpus_matches_byte_for_byte() -> pqcore_types::Result<()> {
    assert_eq!(run_kat_corpus()?, 3000);
    Ok(())
}

// REQ: PQC-ALG-001
#[test]
fn mlkem_acvp_keygen_and_encapdecap_match() -> pqcore_types::Result<()> {
    assert_eq!(run_acvp_keygen()?, 75);
    let report = run_acvp_encapdecap()?;
    assert_eq!(report.encapsulation, 75);
    assert_eq!(report.decapsulation, 30);
    assert_eq!(report.encapsulation_key_check, 30);
    assert_eq!(report.decapsulation_key_check, 30);
    assert_eq!(report.total(), 165);
    let combined = run_acvp_corpus()?;
    assert_eq!(combined.total(), 240);
    Ok(())
}

// REQ: PQC-VER-004
#[test]
fn mlkem_wycheproof_hashes_match_pins() -> pqcore_types::Result<()> {
    assert_eq!(
        pqcore_vectors::mlkem::verify_wycheproof_hashes()?,
        pqcore_vectors::mlkem::WYCHEPROOF_MLKEM_FILE_HASHES.len()
    );
    Ok(())
}

// REQ: PQC-VER-004
#[test]
fn mlkem_wycheproof_corpus_matches() -> pqcore_types::Result<()> {
    let report = pqcore_vectors::mlkem::run_wycheproof_corpus()?;
    assert_eq!(report.keygen, 300);
    assert_eq!(report.encaps, 399);
    assert_eq!(report.decaps, 483);
    assert_eq!(report.rejected_shape, 516);
    assert_eq!(report.total(), 1698);
    Ok(())
}
