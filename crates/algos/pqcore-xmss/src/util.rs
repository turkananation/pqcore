//! Allocation-free slice helpers shared by the XMSS modules.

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

/// Reads a big-endian `u64` at `offset`, or zero when out of range.
pub(crate) fn u64_be(source: &[u8], offset: usize) -> u64 {
    source
        .get(offset..offset.saturating_add(8))
        .and_then(|chunk| <[u8; 8]>::try_from(chunk).ok())
        .map(u64::from_be_bytes)
        .unwrap_or(0)
}

/// Writes `value` as a `length`-byte big-endian integer at `offset`.
///
/// This is RFC 8391's `toByte(value, length)`: the value occupies the least
/// significant bytes, so a 32-byte encoding of a small index is mostly zeros
/// followed by the eight significant bytes.
pub(crate) fn put_be(target: &mut [u8], offset: usize, value: u64, length: usize) {
    let bytes = value.to_be_bytes();
    let width = length.min(bytes.len());
    let start = bytes.len().saturating_sub(width);
    let target_offset = offset.saturating_add(length.saturating_sub(width));
    if let Some(source) = bytes.get(start..) {
        put(target, target_offset, source);
    }
}

/// Reads a big-endian integer of `length` bytes at `offset`.
pub(crate) fn get_be(source: &[u8], offset: usize, length: usize) -> u64 {
    let Some(bytes) = slice(source, offset, length) else {
        return 0;
    };
    let mut value = 0_u64;
    for byte in bytes {
        value = value.wrapping_shl(8) | u64::from(*byte);
    }
    value
}
