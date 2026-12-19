//! Shared identifiers, size contracts, typed errors, and service indicators.
//!
//! `no_std`, allocation-free, and free of `unsafe`. Every PQCore crate uses
//! the error and identifier types defined here.

#![no_std]
#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::unreachable,
    clippy::todo,
    clippy::unimplemented,
    clippy::indexing_slicing
)]

pub mod alg_id;
pub mod entropy;
pub mod error;
pub mod indicator;
pub mod params;
pub mod traits;

pub use alg_id::AlgId;
pub use entropy::{EntropyDeclaration, EntropySourceClass, MIN_KEYGEN_ENTROPY_BITS};
pub use error::{Error, ErrorCode, Result};
pub use indicator::ServiceIndicator;
pub use params::ParameterSet;
pub use traits::{Entropy, Hash, Kem, Mac, Rbg, Signature, StateStore, StatefulSignature, Xof};
