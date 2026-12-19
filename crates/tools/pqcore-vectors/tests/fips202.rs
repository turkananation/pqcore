//! FIPS 202 corpus and differential harness tests.

use pqcore_vectors::fips202::{
    FIPS202_FILE_HASHES, Fips202Function, corpus_dir, corpus_vector_count, parse_examples,
    parse_truncation, run_corpus, verify_corpus_hashes,
};

// REQ: PQC-VER-003
#[test]
fn corpus_hashes_and_schema_are_strict() -> pqcore_types::Result<()> {
    assert_eq!(verify_corpus_hashes()?, FIPS202_FILE_HASHES.len());
    let directory = corpus_dir();
    let (examples, report) = parse_examples(&directory.join("all_examples.json"))?;
    assert_eq!(examples.len(), 36);
    assert_eq!(report.runnable, 36);
    assert_eq!(report.skipped_non_byte_messages, 0);
    let truncation = parse_truncation(&directory.join("shake_truncation.json"))?;
    assert_eq!(truncation.len(), 9);
    let mut functions: Vec<Fips202Function> = examples.iter().map(|v| v.function()).collect();
    functions.sort_by_key(|function| function.name());
    functions.dedup();
    assert_eq!(functions.len(), 6);
    Ok(())
}

// REQ: PQC-VER-003
#[test]
fn checked_in_fips202_corpus_matches_owned_and_oracle() -> pqcore_types::Result<()> {
    let report = run_corpus()?;
    assert_eq!(report.runnable, 36);
    assert_eq!(corpus_vector_count()?, 57);
    Ok(())
}
