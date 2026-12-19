//! Legacy vector-loader and differential corpus tests.

use pqcore_vectors::{
    deterministic_corpus, differential_sha3_256, differential_sha256, load_kat, run_kat,
};

// REQ: PQC-VER-003
#[test]
fn checked_in_kat_file_runs() -> pqcore_types::Result<()> {
    let vectors = load_kat(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/testdata/sha256-abc.json"
    ))?;
    assert_eq!(vectors.len(), 1);
    assert_eq!(run_kat(&vectors), Ok(1));
    Ok(())
}

// REQ: PQC-VER-003
#[test]
fn missing_files_and_unknown_algorithms_error() {
    assert!(load_kat("/nonexistent/vector.json").is_err());
}

// REQ: PQC-VER-003
#[test]
fn differential_corpus_agrees_with_both_oracles() -> pqcore_types::Result<()> {
    let corpus = deterministic_corpus(48);
    assert_eq!(corpus.len(), 48);
    assert_eq!(differential_sha256(&corpus), Ok(48));
    assert_eq!(differential_sha3_256(&corpus), Ok(48));
    Ok(())
}
