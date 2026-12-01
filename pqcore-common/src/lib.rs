//! Shared primitives for the `pqcore` post-quantum cryptography suite.
//!
//! This crate provides:
//! - Constant-time utilities built on `subtle`
//! - Zeroizing wrappers for secret material
//! - Common error types and result aliases
//! - Foundational traits used across algorithm crates
//!
//! All code is `no_std`-compatible. Enable the `alloc` or `std` feature
//! as needed.

#![no_std]
#![cfg_attr(docsrs, feature(doc_cfg))]
#![forbid(unsafe_code)]
#![warn(
    missing_docs,
    rust_2018_idioms,
    unused_lifetimes,
    unused_qualifications
)]

#[cfg(feature = "alloc")]
extern crate alloc;

pub mod ct;
pub mod error;
pub mod secret;
pub mod traits;

// Re-exports for convenience
pub use ct::{Choice, ConditionallySelectable, ConstantTimeEq, CtOption};
pub use error::{Error, Result};
pub use secret::{SecretBytes, SecretArray};
pub use traits::{Kem, SignatureScheme};

/// Prelude that brings the most commonly used items into scope.
pub mod prelude {
    pub use crate::ct::{Choice, ConditionallySelectable, ConstantTimeEq, CtOption};
    pub use crate::error::{Error, Result};
    pub use crate::secret::{SecretBytes, SecretArray};
    pub use crate::traits::{Kem, SignatureScheme};
}
