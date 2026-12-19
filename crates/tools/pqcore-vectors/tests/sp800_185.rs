//! SP 800-185 corpus conformance test.

use pqcore_vectors::sp800_185::{SP800185_FILE_HASH, run_corpus};

// REQ: PQC-ALG-006
#[test]
fn sp800_185_examples_match() -> pqcore_types::Result<()> {
    assert_eq!(SP800185_FILE_HASH.len(), 64);
    assert_eq!(run_corpus()?, 40);
    Ok(())
}
