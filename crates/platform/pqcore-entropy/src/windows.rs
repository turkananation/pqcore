//! Windows OS CSPRNG callback adapter.
//!
//! The callback body lives in the Windows integration layer and should call
//! `BCryptGenRandom` with `BCRYPT_USE_SYSTEM_PREFERRED_RNG`. The call must be
//! made with `unsafe` FFI in that host layer, outside this crate's
//! `forbid(unsafe_code)` boundary. A callback failure is returned unchanged
//! and never replaced with a weaker fallback.
//!
//! `pqcore-platform-std` has no Windows entropy source of its own: its
//! Unix-like `/dev/urandom` adapter returns `Unsupported` on non-Unix hosts,
//! so Windows deployments supply this callback instead.

use pqcore_secret::zeroize_volatile;
use pqcore_types::error::Result;
use pqcore_types::traits::Entropy;

/// Windows OS CSPRNG callback adapter.
pub struct WindowsCsprng<F> {
    fill: F,
}

impl<F> WindowsCsprng<F>
where
    F: FnMut(&mut [u8]) -> Result<()>,
{
    /// Wraps the Windows CSPRNG callback.
    pub const fn new(fill: F) -> Self {
        Self { fill }
    }
}

impl<F> Entropy for WindowsCsprng<F>
where
    F: FnMut(&mut [u8]) -> Result<()>,
{
    fn fill(&mut self, out: &mut [u8]) -> Result<()> {
        let result = (self.fill)(out);
        if result.is_err() {
            zeroize_volatile(out);
        }
        result
    }
}
