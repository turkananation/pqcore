//! Mobile OS CSPRNG callbacks and optional mixed hardware entropy.
//!
//! The callback bodies live in the Android or iOS integration layer (JNI or
//! Swift/C). They must call the platform CSPRNG and fail if it fails. No
//! Android or iOS device test is claimed by this crate.

use pqcore_hash::Shake256;
use pqcore_secret::zeroize_volatile;
use pqcore_types::error::{Error, Result};
use pqcore_types::traits::Entropy;

const MIX_DOMAIN: &[u8] = b"PQCore-Mobile-Mixed-Entropy-v1";
const DETAIL_MIX: u32 = 0x0E21;
const MIX_CHUNK_BYTES: usize = 64;

/// Android OS CSPRNG callback adapter.
///
/// The callback should be backed by Android `getrandom`/`getrandom(2)` or by
/// `java.security.SecureRandom.nextBytes` through JNI. A callback failure is
/// returned unchanged and never replaced with a weaker fallback.
pub struct AndroidCsprng<F> {
    fill: F,
}

impl<F> AndroidCsprng<F>
where
    F: FnMut(&mut [u8]) -> Result<()>,
{
    /// Wraps the Android CSPRNG callback.
    pub const fn new(fill: F) -> Self {
        Self { fill }
    }
}

impl<F> Entropy for AndroidCsprng<F>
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

/// iOS OS CSPRNG callback adapter.
///
/// The callback should call `SecRandomCopyBytes(kSecRandomDefault, ...)` and
/// return an error unless it reports `errSecSuccess`. A callback failure is
/// returned unchanged and never replaced with a weaker fallback.
pub struct IosCsprng<F> {
    fill: F,
}

impl<F> IosCsprng<F>
where
    F: FnMut(&mut [u8]) -> Result<()>,
{
    /// Wraps the iOS CSPRNG callback.
    pub const fn new(fill: F) -> Self {
        Self { fill }
    }
}

impl<F> Entropy for IosCsprng<F>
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

/// Combines an OS CSPRNG with an optional hardware source through SHAKE256.
///
/// Both sources are required for every call; a failure in either source is
/// returned as a typed error after zeroizing temporary buffers. To use only
/// the OS CSPRNG, pass the OS adapter directly instead of constructing this
/// type. Hardware health testing can be layered by wrapping the hardware
/// source in [`CheckedEntropy`](crate::CheckedEntropy).
pub struct MixedEntropy<O, H> {
    os: O,
    hardware: H,
}

impl<O: Entropy, H: Entropy> MixedEntropy<O, H> {
    /// Wraps the OS and hardware entropy sources.
    pub const fn new(os: O, hardware: H) -> Self {
        Self { os, hardware }
    }
}

impl<O: Entropy, H: Entropy> Entropy for MixedEntropy<O, H> {
    fn fill(&mut self, out: &mut [u8]) -> Result<()> {
        let result = self.fill_inner(out);
        if result.is_err() {
            zeroize_volatile(out);
        }
        result
    }
}

impl<O: Entropy, H: Entropy> MixedEntropy<O, H> {
    fn fill_inner(&mut self, out: &mut [u8]) -> Result<()> {
        if out.is_empty() {
            return Ok(());
        }
        let mut offset = 0_usize;
        let mut chunk_index = 0_u64;
        while offset < out.len() {
            let remaining = out.len().saturating_sub(offset);
            let chunk_length = remaining.min(MIX_CHUNK_BYTES);
            let end = offset
                .checked_add(chunk_length)
                .ok_or_else(|| Error::overflow(DETAIL_MIX))?;
            let target = out
                .get_mut(offset..end)
                .ok_or_else(|| Error::internal(DETAIL_MIX))?;
            mix_chunk(&mut self.os, &mut self.hardware, target, chunk_index)?;
            offset = end;
            chunk_index = chunk_index.wrapping_add(1);
        }
        Ok(())
    }
}

fn mix_chunk(
    os: &mut impl Entropy,
    hardware: &mut impl Entropy,
    target: &mut [u8],
    chunk_index: u64,
) -> Result<()> {
    let mut os_bytes = [0_u8; MIX_CHUNK_BYTES];
    let mut hw_bytes = [0_u8; MIX_CHUNK_BYTES];
    let take = target.len();
    let result = fill_and_mix(
        os,
        hardware,
        &mut os_bytes,
        &mut hw_bytes,
        target,
        take,
        chunk_index,
    );
    zeroize_volatile(&mut os_bytes);
    zeroize_volatile(&mut hw_bytes);
    result
}

fn fill_and_mix(
    os: &mut impl Entropy,
    hardware: &mut impl Entropy,
    os_bytes: &mut [u8],
    hw_bytes: &mut [u8],
    target: &mut [u8],
    take: usize,
    chunk_index: u64,
) -> Result<()> {
    let os_prefix = os_bytes
        .get_mut(..take)
        .ok_or_else(|| Error::invalid_length(DETAIL_MIX))?;
    os.fill(os_prefix)?;
    let hw_prefix = hw_bytes
        .get_mut(..take)
        .ok_or_else(|| Error::invalid_length(DETAIL_MIX))?;
    hardware.fill(hw_prefix)?;
    let mut shake = Shake256::new()?;
    shake.update(MIX_DOMAIN)?;
    shake.update(&chunk_index.to_be_bytes())?;
    shake.update(&[u8::try_from(take).map_err(|_| Error::invalid_length(DETAIL_MIX))?])?;
    shake.update(os_prefix)?;
    shake.update(hw_prefix)?;
    shake.squeeze(target)
}
