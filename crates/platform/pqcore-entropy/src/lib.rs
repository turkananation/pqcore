//! Platform entropy health testing, conditioning, and device adapters.
//!
//! This crate is `no_std` and allocation-free. It provides SP 800-90B-style
//! continuous health tests, startup diversity checks, SHAKE256 conditioning,
//! a checked entropy wrapper implementing [`pqcore_types::Entropy`], an
//! ID Quantique QRNG transport adapter, and Android/iOS OS-CSPRNG callback
//! adapters. Local mock tests are not a validation of any physical source or
//! mobile operating system.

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

pub mod checked;
pub mod health;
pub mod mobile;
pub mod qrng;
pub mod windows;

pub use checked::{CheckedEntropy, RawEntropySource, condition_entropy};
pub use health::{AdaptiveProportionTest, HealthMonitor, HealthTestConfig, RepetitionCountTest};
pub use mobile::{AndroidCsprng, IosCsprng, MixedEntropy};
pub use qrng::{IdQuantiqueQrng, QrngStatus, QrngTransport};
pub use windows::WindowsCsprng;
