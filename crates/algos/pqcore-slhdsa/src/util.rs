//! Panic-free slice, bit, and integer helpers shared by the SLH-DSA modules.

/// Largest supported security parameter `n`, in bytes (category 5).
pub(crate) const MAX_N: usize = 32;
/// Largest WOTS+ `len` across the FIPS 205 parameter sets.
pub(crate) const MAX_WOTS_LEN: usize = 67;
/// Largest FORS `k` across the FIPS 205 parameter sets.
pub(crate) const MAX_FORS_TREES: usize = 35;
/// Largest message digest `m` across the FIPS 205 parameter sets.
pub(crate) const MAX_DIGEST: usize = 49;
/// Largest hash block (SHA-512).
pub(crate) const MAX_BLOCK: usize = 128;
/// Largest FIPS 205 signature (SLH-DSA-SHAKE-256f).
pub(crate) const MAX_SIGNATURE: usize = 49_856;

/// Returns the sub-slice `bytes[start .. start + length]`.
pub(crate) fn slice(bytes: &[u8], start: usize, length: usize) -> Option<&[u8]> {
    let end = start.checked_add(length)?;
    bytes.get(start..end)
}

/// Returns the mutable sub-slice `bytes[start .. start + length]`.
pub(crate) fn slice_mut(bytes: &mut [u8], start: usize, length: usize) -> Option<&mut [u8]> {
    let end = start.checked_add(length)?;
    bytes.get_mut(start..end)
}

/// Copies `value` into `out` at `offset` when the range fits.
pub(crate) fn put(out: &mut [u8], offset: usize, value: &[u8]) {
    if let Some(target) = slice_mut(out, offset, value.len()) {
        target.copy_from_slice(value);
    }
}

/// Ceiling division for a non-zero divisor.
pub(crate) fn ceil_div(value: usize, divisor: usize) -> usize {
    value
        .checked_add(divisor.saturating_sub(1))
        .and_then(|sum| sum.checked_div(divisor))
        .unwrap_or(0)
}

/// Returns an all-ones mask of the low `bits` bits.
pub(crate) fn low_mask(bits: usize) -> u64 {
    if bits >= 64 {
        return u64::MAX;
    }
    let shift = u32::try_from(bits).unwrap_or(0);
    1_u64.checked_shl(shift).unwrap_or(0).wrapping_sub(1)
}

/// Interprets at most the first eight bytes as a big-endian integer.
pub(crate) fn to_u64(bytes: &[u8]) -> u64 {
    let mut value = 0_u64;
    for byte in bytes.iter().take(8) {
        value = value.wrapping_shl(8) | u64::from(*byte);
    }
    value
}

/// Writes the low `out.len()` bytes of `value` big-endian.
pub(crate) fn to_bytes(value: u64, out: &mut [u8]) {
    let width = out.len();
    for (index, slot) in out.iter_mut().enumerate() {
        let shift = width.wrapping_sub(1).wrapping_sub(index).wrapping_mul(8);
        let shift = u32::try_from(shift).unwrap_or(0);
        let byte = value.checked_shr(shift).unwrap_or(0) & 0xFF;
        *slot = u8::try_from(byte).unwrap_or(0);
    }
}

/// Extracts `out.len()` base-`2^b` digits from `input`, most significant first.
///
/// FIPS 205 Algorithm 4. Returns `false` when the input is too short.
pub(crate) fn base2b(input: &[u8], bits: usize, out: &mut [u32]) -> bool {
    if bits == 0 || bits > 16 {
        return false;
    }
    let mask = u32::try_from(low_mask(bits)).unwrap_or(0);
    let mut accumulator = 0_u64;
    let mut available = 0_usize;
    let mut read = 0_usize;
    for slot in out.iter_mut() {
        while available < bits {
            let Some(byte) = input.get(read).copied() else {
                return false;
            };
            read = read.wrapping_add(1);
            accumulator = accumulator.wrapping_shl(8) | u64::from(byte);
            available = available.wrapping_add(8);
        }
        available = available.wrapping_sub(bits);
        let shift = u32::try_from(available).unwrap_or(0);
        let digit = accumulator.checked_shr(shift).unwrap_or(0) & u64::from(mask);
        *slot = u32::try_from(digit).unwrap_or(0);
        accumulator &= low_mask(available);
    }
    true
}
