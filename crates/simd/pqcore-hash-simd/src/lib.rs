//! Four-way SHA-2 multi-buffer backend.
//!
//! [`SimdMultibuffer`] implements [`pqcore_hash::multibuffer::MultibufferHash`]
//! by running four independent SHA-256 or SHA-512 messages through one
//! interleaved compression driver. On x86_64 the compression function has an
//! AVX2 kernel selected by a cached CPUID/XGETBV probe; on aarch64 it has a
//! NEON kernel (NEON is mandatory there); every other target falls back to the
//! portable per-lane hashers. SHAKE256 is not this backend's job and delegates
//! to [`pqcore_hash::multibuffer::PortableMultibuffer`].
//!
//! The `intrinsics` module is the only module containing `unsafe`. No speedup
//! or side-channel claim is made; the evidence is bit-identical differential
//! testing against the one-shot hashers.

#![no_std]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::unreachable,
    clippy::todo,
    clippy::unimplemented,
    clippy::indexing_slicing
)]

mod driver;
mod intrinsics;

use pqcore_hash::multibuffer::{LANES, MultibufferHash, PortableMultibuffer};
use pqcore_types::Result;

/// Safe four-way multi-buffer SHA-2 backend.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct SimdMultibuffer;

impl SimdMultibuffer {
    /// Creates the stateless backend.
    pub const fn new() -> Self {
        Self
    }
}

impl MultibufferHash for SimdMultibuffer {
    fn sha256(&self, messages: [&[&[u8]]; LANES], outputs: [&mut [u8]; LANES]) -> Result<()> {
        driver::sha256(messages, outputs)
    }

    fn sha512(&self, messages: [&[&[u8]]; LANES], outputs: [&mut [u8]; LANES]) -> Result<()> {
        driver::sha512(messages, outputs)
    }

    fn shake256(&self, messages: [&[&[u8]]; LANES], outputs: [&mut [u8]; LANES]) -> Result<()> {
        PortableMultibuffer.shake256(messages, outputs)
    }
}
