//! C ABI for the PQCore cryptographic module boundary.
//!
//! The `unsafe` surface is confined to `ffi.rs`; handles are opaque 64-bit
//! values with generation counters. Claim boundary: the module behind this ABI
//! is designed to be submitted for FIPS 140-3 validation, not validated.

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::unreachable,
    clippy::todo,
    clippy::unimplemented,
    clippy::indexing_slicing,
    clippy::undocumented_unsafe_blocks,
    clippy::multiple_unsafe_ops_per_block
)]

// A Rust panic must never unwind across the C boundary: release artifacts are
// built with `panic = "abort"`. The release cfg is verified against the real
// build by packaging/checks/check-ffi-abi.sh; a compile-time gate here would
// also fire for `cargo test --release`, whose harness intentionally unwinds.

pub mod error;
pub mod ffi;
pub mod handle;
pub mod types;

pub use error::{
    PQCORE_AUTHENTICATION_FAILED, PQCORE_ENTROPY_FAILURE, PQCORE_INTEGRITY_FAILED, PQCORE_INTERNAL,
    PQCORE_INVALID_ARGUMENT, PQCORE_INVALID_LENGTH, PQCORE_INVALID_STATE, PQCORE_NOT_INITIALIZED,
    PQCORE_OK, PQCORE_OUT_OF_RANGE, PQCORE_OVERFLOW, PQCORE_SELF_TEST_FAILED, PQCORE_UNSUPPORTED,
    PqcoreError,
};
pub use types::{
    PQCORE_ABI_VERSION, PQCORE_STATE_ERROR, PQCORE_STATE_OPERATIONAL, PQCORE_STATE_SELF_TESTING,
    PQCORE_STATE_UNINITIALIZED, PqcoreModule, PqcoreServiceOutput,
};
