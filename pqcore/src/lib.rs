//! # pqcore
//!
//! Modular, constant-time post-quantum cryptography suite for Rust.
//!
//! ## Design goals
//!
//! - **Modular**: each NIST algorithm lives in its own crate; enable only what you need.
//! - **Easy APIs**: high-level, hard-to-misuse types with clear ownership and zeroization.
//! - **Constant-time**: secret-dependent operations are written to avoid timing leaks.
//! - **FIPS 140-3 oriented**: module boundary, self-test hooks, and approved-mode support
//!   are designed in from the start (see the `fips` feature).
//!
//! ## Status
//!
//! This is an early scaffold. The public API shape and crate layout are in place;
//! the actual lattice arithmetic, NTT, sampling, and full KEM/signature implementations
//! are not yet present.
//!
//! ## Feature flags
//!
//! | Feature  | Description                                      |
//! |----------|--------------------------------------------------|
//! | `mlkem`  | ML-KEM (FIPS 203) — enabled by default           |
//! | `mldsa`  | ML-DSA (FIPS 204) — enabled by default           |
//! | `slhdsa` | SLH-DSA (FIPS 205)                               |
//! | `hybrid` | Hybrid KEMs (X25519MLKEM768, …)                  |
//! | `fips`   | Module state machine & self-test helpers         |
//! | `std`    | Standard library support                         |
//! | `alloc`  | Allocation support (required for most users)     |
//!
//! ## Example (once implemented)
//!
//! ```rust,ignore
//! use pqcore::mlkem::MlKem768;
//! use rand_core::OsRng;
//!
//! let (pk, sk) = MlKem768::keygen(&mut OsRng)?;
//! let (ct, ss_sender) = MlKem768::encapsulate(&pk, &mut OsRng)?;
//! let ss_receiver = MlKem768::decapsulate(&sk, &ct);
//! assert_eq!(ss_sender.as_ref(), ss_receiver.as_ref());
//! ```

#![no_std]
#![cfg_attr(docsrs, feature(doc_cfg))]
#![forbid(unsafe_code)]
#![warn(missing_docs, rust_2018_idioms)]

#[cfg(feature = "alloc")]
extern crate alloc;

// Re-export the common foundation
pub use pqcore_common as common;
pub use pqcore_common::{Error, Result};

#[cfg(feature = "mlkem")]
#[cfg_attr(docsrs, doc(cfg(feature = "mlkem")))]
pub mod mlkem {
    //! ML-KEM (FIPS 203)
    pub use pqcore_mlkem::*;
}

#[cfg(feature = "mldsa")]
#[cfg_attr(docsrs, doc(cfg(feature = "mldsa")))]
pub mod mldsa {
    //! ML-DSA (FIPS 204)
    pub use pqcore_mldsa::*;
}

#[cfg(feature = "slhdsa")]
#[cfg_attr(docsrs, doc(cfg(feature = "slhdsa")))]
pub mod slhdsa {
    //! SLH-DSA (FIPS 205)
    pub use pqcore_slhdsa::*;
}

#[cfg(feature = "hybrid")]
#[cfg_attr(docsrs, doc(cfg(feature = "hybrid")))]
pub mod hybrid {
    //! Hybrid KEMs
    pub use pqcore_hybrid::*;
}

#[cfg(feature = "fips")]
#[cfg_attr(docsrs, doc(cfg(feature = "fips")))]
pub mod fips {
    //! FIPS 140-3 module support
    pub use pqcore_fips::*;
}

/// Convenient prelude.
pub mod prelude {
    pub use pqcore_common::prelude::*;

    #[cfg(feature = "mlkem")]
    pub use crate::mlkem::MlKem768;

    #[cfg(feature = "mldsa")]
    pub use crate::mldsa::MlDsa65;
}
