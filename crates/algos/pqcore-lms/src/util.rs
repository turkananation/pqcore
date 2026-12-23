//! Allocation-free slice helpers shared by the LMS modules.

/// Copies `source` into `target` at `offset`, doing nothing if it does not fit.
pub(crate) fn put(target: &mut [u8], offset: usize, source: &[u8]) {
    if let Some(slot) = target.get_mut(offset..offset.saturating_add(source.len())) {
        slot.copy_from_slice(source);
    }
}

/// Returns `len` bytes at `offset`, or `None`.
pub(crate) fn slice(source: &[u8], offset: usize, len: usize) -> Option<&[u8]> {
    source.get(offset..offset.checked_add(len)?)
}

/// Returns `len` mutable bytes at `offset`, or `None`.
pub(crate) fn slice_mut(source: &mut [u8], offset: usize, len: usize) -> Option<&mut [u8]> {
    source.get_mut(offset..offset.checked_add(len)?)
}

/// Reads a big-endian `u32` at `offset`, or zero when out of range.
pub(crate) fn u32_be(source: &[u8], offset: usize) -> u32 {
    source
        .get(offset..offset.saturating_add(4))
        .and_then(|chunk| <[u8; 4]>::try_from(chunk).ok())
        .map(u32::from_be_bytes)
        .unwrap_or(0)
}

/// Reads a big-endian `u16` at `offset`, or zero when out of range.
#[cfg(feature = "signing")]
pub(crate) fn u16_be(source: &[u8], offset: usize) -> u16 {
    source
        .get(offset..offset.saturating_add(2))
        .and_then(|chunk| <[u8; 2]>::try_from(chunk).ok())
        .map(u16::from_be_bytes)
        .unwrap_or(0)
}

/// Reads a big-endian `u64` at `offset`, or zero when out of range.
#[cfg(feature = "signing")]
pub(crate) fn u64_be(source: &[u8], offset: usize) -> u64 {
    source
        .get(offset..offset.saturating_add(8))
        .and_then(|chunk| <[u8; 8]>::try_from(chunk).ok())
        .map(u64::from_be_bytes)
        .unwrap_or(0)
}
