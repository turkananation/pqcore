//! WebAssembly platform adapter.
//!
//! `wasm32-unknown-unknown` has no entropy source of its own. The host binding
//! (JavaScript, outside this repository) must supply a CSPRNG through
//! [`HostEntropy`] and the module image through [`HostIntegrityRegion`]. This
//! crate makes no claim that the host is trustworthy.

#![no_std]
#![forbid(unsafe_code)]

use pqcore_drbg::EntropySource;
use pqcore_module::integrity::{INTEGRITY_DIGEST_BYTES, SliceIntegrityRegion};
use pqcore_types::Result;

/// Entropy supplied by the wasm host.
pub struct HostEntropy<F> {
    fill: F,
}

impl<F> HostEntropy<F>
where
    F: FnMut(&mut [u8]) -> Result<()>,
{
    /// Wraps the host entropy callback.
    pub const fn new(fill: F) -> Self {
        Self { fill }
    }
}

impl<F> EntropySource for HostEntropy<F>
where
    F: FnMut(&mut [u8]) -> Result<()>,
{
    fn fill(&mut self, out: &mut [u8]) -> Result<()> {
        (self.fill)(out)
    }
}

/// Integrity region over a host-provided module image.
pub type HostIntegrityRegion<'a> = SliceIntegrityRegion<'a>;

/// Binds a host image and expected digest.
pub const fn host_integrity_region<'a>(
    image: &'a [u8],
    expected: &'a [u8; INTEGRITY_DIGEST_BYTES],
) -> HostIntegrityRegion<'a> {
    SliceIntegrityRegion::new(image, expected)
}
