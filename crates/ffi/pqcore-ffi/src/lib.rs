//! C ABI for the PQCore cryptographic module boundary.
//!
//! The `unsafe` surface is confined to the ABI modules (`ffi`, `mlkem`,
//! `mldsa`, `entropy`); handles are opaque 64-bit values with generation
//! counters. Claim boundary: the module behind this ABI is designed to be
//! submitted for FIPS 140-3 validation, not validated.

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

pub mod entropy;
pub mod error;
pub mod ffi;
pub mod fndsa;
pub mod handle;
pub mod hqc;
pub mod integrity;
pub mod lms;
pub mod mldsa;
pub mod mlkem;
mod service;
pub mod slhdsa;
pub mod types;

pub use error::{
    PQCORE_AUTHENTICATION_FAILED, PQCORE_ENTROPY_FAILURE, PQCORE_INTEGRITY_FAILED, PQCORE_INTERNAL,
    PQCORE_INVALID_ARGUMENT, PQCORE_INVALID_LENGTH, PQCORE_INVALID_STATE, PQCORE_NOT_INITIALIZED,
    PQCORE_OK, PQCORE_OUT_OF_RANGE, PQCORE_OVERFLOW, PQCORE_SELF_TEST_FAILED, PQCORE_UNSUPPORTED,
    PqcoreError,
};
pub use pqcore_abi::{ENTROPY_CALLBACK_OK, EntropyCallbackDescriptor, EntropyFillFn};
pub use types::{
    PQCORE_ABI_VERSION, PQCORE_ENTROPY_CLASS_HARDWARE_TRNG, PQCORE_ENTROPY_CLASS_HYBRID,
    PQCORE_ENTROPY_CLASS_OS_CSPRNG, PQCORE_ENTROPY_CLASS_QRNG, PQCORE_ENTROPY_CLASS_TEST_MOCK,
    PQCORE_MLDSA44_PUBLIC_KEY_BYTES, PQCORE_MLDSA44_SECRET_KEY_BYTES,
    PQCORE_MLDSA44_SIGNATURE_BYTES, PQCORE_MLDSA65_PUBLIC_KEY_BYTES,
    PQCORE_MLDSA65_SECRET_KEY_BYTES, PQCORE_MLDSA65_SIGNATURE_BYTES,
    PQCORE_MLDSA87_PUBLIC_KEY_BYTES, PQCORE_MLDSA87_SECRET_KEY_BYTES,
    PQCORE_MLDSA87_SIGNATURE_BYTES, PQCORE_MLKEM_SHARED_SECRET_BYTES,
    PQCORE_MLKEM512_CIPHERTEXT_BYTES, PQCORE_MLKEM512_DECAPSULATION_KEY_BYTES,
    PQCORE_MLKEM512_ENCAPSULATION_KEY_BYTES, PQCORE_MLKEM768_CIPHERTEXT_BYTES,
    PQCORE_MLKEM768_DECAPSULATION_KEY_BYTES, PQCORE_MLKEM768_ENCAPSULATION_KEY_BYTES,
    PQCORE_MLKEM1024_CIPHERTEXT_BYTES, PQCORE_MLKEM1024_DECAPSULATION_KEY_BYTES,
    PQCORE_MLKEM1024_ENCAPSULATION_KEY_BYTES, PQCORE_STATE_ERROR, PQCORE_STATE_OPERATIONAL,
    PQCORE_STATE_SELF_TESTING, PQCORE_STATE_UNINITIALIZED, PqcoreBuffer, PqcoreConstBuffer,
    PqcoreEntropyCallbackDescriptor, PqcoreEntropyFillFn, PqcoreModule, PqcoreServiceOutput,
};
