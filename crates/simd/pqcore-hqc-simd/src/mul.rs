//! Lane-structured carry-less multiplication modulo `X^n - 1`.
//!
//! The recursive splitting is Karatsuba; the base case XORs four-word right
//! operands at a time into fixed lanes so the inner loop is auto-vectorizable.

use pqcore_hqc::{Hqc256, HqcParams};
use pqcore_secret::zeroize_volatile_u64;
use pqcore_types::{Error, Result};

use crate::LANES;

/// Largest number of 64-bit words over all parameter sets.
const MAX_WORDS: usize = Hqc256::N.div_ceil(64);
const KARATSUBA_THRESHOLD: usize = 16;
const DETAIL: u32 = 0x1203;

fn length_error() -> Error {
    Error::invalid_length(DETAIL)
}

/// Workspace for one multiplication, zeroized on drop.
struct MulWork {
    unreduced: [u64; MAX_WORDS * 2],
    scratch: [u64; MAX_WORDS * 4 + 128],
}

impl MulWork {
    const fn new() -> Self {
        Self {
            unreduced: [0; MAX_WORDS * 2],
            scratch: [0; MAX_WORDS * 4 + 128],
        }
    }
}

impl Drop for MulWork {
    fn drop(&mut self) {
        zeroize_volatile_u64(&mut self.unreduced);
        zeroize_volatile_u64(&mut self.scratch);
    }
}

/// Operand and result words held for one multiplication.
struct WordBuffers {
    left: [u64; MAX_WORDS],
    right: [u64; MAX_WORDS],
    product: [u64; MAX_WORDS],
}

impl WordBuffers {
    const fn new() -> Self {
        Self {
            left: [0; MAX_WORDS],
            right: [0; MAX_WORDS],
            product: [0; MAX_WORDS],
        }
    }
}

impl Drop for WordBuffers {
    fn drop(&mut self) {
        zeroize_volatile_u64(&mut self.left);
        zeroize_volatile_u64(&mut self.right);
        zeroize_volatile_u64(&mut self.product);
    }
}

/// Packs little-endian bytes into words and masks bits at or beyond `n`.
fn to_words(n: usize, bytes: &[u8], words: &mut [u64]) -> Result<()> {
    if bytes.len() != n.div_ceil(8) || words.len() != n.div_ceil(64) {
        return Err(length_error());
    }
    for (index, word) in words.iter_mut().enumerate() {
        let mut value = 0_u64;
        for offset in 0..8_usize {
            let byte = bytes
                .get(index.wrapping_mul(8).wrapping_add(offset))
                .copied()
                .unwrap_or(0);
            value |= u64::from(byte) << offset.wrapping_mul(8);
        }
        *word = value;
    }
    let used = n % 64;
    if used != 0 {
        let mask = 1_u64
            .checked_shl(u32::try_from(used).unwrap_or(0))
            .and_then(|value| value.checked_sub(1))
            .ok_or_else(length_error)?;
        if let Some(last) = words.last_mut() {
            *last &= mask;
        }
    }
    Ok(())
}

/// Unpacks words into little-endian bytes.
fn from_words(n: usize, words: &[u64], bytes: &mut [u8]) -> Result<()> {
    if words.len() != n.div_ceil(64) || bytes.len() != n.div_ceil(8) {
        return Err(length_error());
    }
    for (index, word) in words.iter().enumerate() {
        for offset in 0..8_usize {
            let shift = u32::try_from(offset.wrapping_mul(8)).unwrap_or(0);
            // Infallible branchless narrowing: the low byte of a shift.
            let byte = word.wrapping_shr(shift).to_le_bytes()[0];
            if let Some(slot) = bytes.get_mut(index.wrapping_mul(8).wrapping_add(offset)) {
                *slot = byte;
            }
        }
    }
    Ok(())
}

/// Multiplies two `n`-bit polynomials modulo `X^n - 1`.
pub(crate) fn kernel_mul(n: usize, out: &mut [u8], left: &[u8], right: &[u8]) -> Result<()> {
    let count = n.div_ceil(64);
    let bytes = n.div_ceil(8);
    if out.len() != bytes || left.len() != bytes || right.len() != bytes {
        return Err(length_error());
    }
    let mut buffers = WordBuffers::new();
    let mut work = MulWork::new();
    {
        let target = buffers.left.get_mut(..count).ok_or_else(length_error)?;
        to_words(n, left, target)?;
        let target = buffers.right.get_mut(..count).ok_or_else(length_error)?;
        to_words(n, right, target)?;
    }
    let left_words = buffers.left.get(..count).ok_or_else(length_error)?;
    let right_words = buffers.right.get(..count).ok_or_else(length_error)?;
    let product = buffers.product.get_mut(..count).ok_or_else(length_error)?;
    vect_mul(n, product, left_words, right_words, &mut work)?;
    from_words(n, product, out)
}

/// Multiplies and reduces into `out`.
fn vect_mul(
    n: usize,
    out: &mut [u64],
    left: &[u64],
    right: &[u64],
    work: &mut MulWork,
) -> Result<()> {
    let words = n.div_ceil(64);
    if out.len() != words || left.len() != words || right.len() != words {
        return Err(length_error());
    }
    let double = words.checked_mul(2).ok_or_else(length_error)?;
    let MulWork { unreduced, scratch } = work;
    let product = unreduced.get_mut(..double).ok_or_else(length_error)?;
    karatsuba(product, left, right, scratch)?;
    reduce(n, out, product)
}

/// Folds a double-length product modulo `X^n - 1`.
fn reduce(n: usize, out: &mut [u64], product: &[u64]) -> Result<()> {
    let words = out.len();
    let double = words.checked_mul(2).ok_or_else(length_error)?;
    if product.len() < double {
        return Err(length_error());
    }
    let remainder = n % 64;
    let shift = u32::try_from(remainder).unwrap_or(0);
    let inverse = 64_u32.wrapping_sub(shift);
    for index in 0..words {
        let low = *product.get(index).ok_or_else(length_error)?;
        let folded = if remainder == 0 {
            *product
                .get(index.wrapping_add(words))
                .ok_or_else(length_error)?
        } else {
            let middle = product
                .get(index.wrapping_add(words).wrapping_sub(1))
                .copied()
                .unwrap_or(0)
                .wrapping_shr(shift);
            let carry = product
                .get(index.wrapping_add(words))
                .copied()
                .unwrap_or(0)
                .wrapping_shl(inverse);
            middle ^ carry
        };
        if let Some(slot) = out.get_mut(index) {
            *slot = low ^ folded;
        }
    }
    let used = n % 64;
    if used != 0 {
        let mask = 1_u64
            .checked_shl(u32::try_from(used).unwrap_or(0))
            .and_then(|value| value.checked_sub(1))
            .ok_or_else(length_error)?;
        if let Some(last) = out.get_mut(words.wrapping_sub(1)) {
            *last &= mask;
        }
    }
    Ok(())
}

/// Lane-structured schoolbook carry-less multiplication.
fn schoolbook(result: &mut [u64], left: &[u64], right: &[u64]) -> Result<()> {
    let words = left.len();
    if right.len() != words || result.len() < words.checked_mul(2).ok_or_else(length_error)? {
        return Err(length_error());
    }
    if crate::intrinsics::schoolbook_xor(result, left, right) {
        return Ok(());
    }
    for slot in result.iter_mut() {
        *slot = 0;
    }
    for (index, left_word) in left.iter().enumerate() {
        let target = result.get_mut(index..).ok_or_else(length_error)?;
        for bit in 0..64_u32 {
            let mask = 0_u64.wrapping_sub((left_word >> bit) & 1);
            let chunks = right.as_chunks::<LANES>();
            for (chunk_index, right_lane) in chunks.0.iter().enumerate() {
                let base = chunk_index.wrapping_mul(LANES);
                let mut low_lane = [0_u64; LANES];
                let mut high_lane = [0_u64; LANES];
                for (lane, value) in right_lane.iter().enumerate() {
                    if let Some(slot) = low_lane.get_mut(lane) {
                        *slot = value.wrapping_shl(bit) & mask;
                    }
                    if let Some(slot) = high_lane.get_mut(lane) {
                        *slot = if bit == 0 {
                            0
                        } else {
                            value.wrapping_shr(64_u32.wrapping_sub(bit)) & mask
                        };
                    }
                }
                for (lane, (low, high)) in low_lane.iter().zip(high_lane.iter()).enumerate() {
                    let position = base.wrapping_add(lane);
                    if let Some(slot) = target.get_mut(position) {
                        *slot ^= *low;
                    }
                    if let Some(slot) = target.get_mut(position.wrapping_add(1)) {
                        *slot ^= *high;
                    }
                }
            }
            let done = chunks.0.len().wrapping_mul(LANES);
            for (offset, value) in chunks.1.iter().enumerate() {
                let position = done.wrapping_add(offset);
                let low = value.wrapping_shl(bit) & mask;
                let high = if bit == 0 {
                    0
                } else {
                    value.wrapping_shr(64_u32.wrapping_sub(bit)) & mask
                };
                if let Some(slot) = target.get_mut(position) {
                    *slot ^= low;
                }
                if let Some(slot) = target.get_mut(position.wrapping_add(1)) {
                    *slot ^= high;
                }
            }
        }
    }
    Ok(())
}

/// Recursive Karatsuba multiplication into a double-length result.
fn karatsuba(result: &mut [u64], left: &[u64], right: &[u64], scratch: &mut [u64]) -> Result<()> {
    let words = left.len();
    if right.len() != words || result.len() != words.checked_mul(2).ok_or_else(length_error)? {
        return Err(length_error());
    }
    if words <= KARATSUBA_THRESHOLD {
        return schoolbook(result, left, right);
    }
    let half = words / 2;
    let upper = words.wrapping_sub(half);
    let (sums, rest) = scratch
        .split_at_mut_checked(upper.checked_mul(4).ok_or_else(length_error)?)
        .ok_or_else(length_error)?;
    let (left_sum, tail) = sums.split_at_mut_checked(upper).ok_or_else(length_error)?;
    let (right_sum, middle) = tail.split_at_mut_checked(upper).ok_or_else(length_error)?;
    let (low, high) = result
        .split_at_mut_checked(half.checked_mul(2).ok_or_else(length_error)?)
        .ok_or_else(length_error)?;
    karatsuba(
        low,
        left.get(..half).ok_or_else(length_error)?,
        right.get(..half).ok_or_else(length_error)?,
        rest,
    )?;
    karatsuba(
        high,
        left.get(half..).ok_or_else(length_error)?,
        right.get(half..).ok_or_else(length_error)?,
        rest,
    )?;
    for (index, slot) in left_sum.iter_mut().enumerate() {
        let low = if index < half {
            left.get(index).copied().unwrap_or(0)
        } else {
            0
        };
        let high = left.get(half.wrapping_add(index)).copied().unwrap_or(0);
        *slot = low ^ high;
    }
    for (index, slot) in right_sum.iter_mut().enumerate() {
        let low = if index < half {
            right.get(index).copied().unwrap_or(0)
        } else {
            0
        };
        let high = right.get(half.wrapping_add(index)).copied().unwrap_or(0);
        *slot = low ^ high;
    }
    karatsuba(middle, left_sum, right_sum, rest)?;
    combine(result, middle, half)
}

/// Folds the middle product into the result.
fn combine(result: &mut [u64], middle: &mut [u64], half: usize) -> Result<()> {
    let offset = half.checked_mul(2).ok_or_else(length_error)?;
    for (index, value) in middle.iter_mut().enumerate() {
        let low = if index < offset {
            result.get(index).copied().unwrap_or(0)
        } else {
            0
        };
        let high = result.get(offset.wrapping_add(index)).copied().unwrap_or(0);
        *value ^= low ^ high;
    }
    let target = result.get_mut(half..).ok_or_else(length_error)?;
    for (slot, value) in target.iter_mut().zip(middle.iter()) {
        *slot ^= *value;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{karatsuba, schoolbook};
    use pqcore_types::{Error, Result};

    #[test]
    fn karatsuba_matches_schoolbook_for_many_sizes() -> Result<()> {
        let mut a = [0_u64; 128];
        let mut b = [0_u64; 128];
        for (index, (left, right)) in a.iter_mut().zip(b.iter_mut()).enumerate() {
            *left = 0x9E37_79B9_7F4A_7C15_u64
                .wrapping_mul(u64::try_from(index).unwrap_or(0).wrapping_add(1));
            *right = 0xD1B5_4A32_D192_ED03_u64
                .rotate_left(u32::try_from(index.checked_rem(64).unwrap_or(0)).unwrap_or(0));
        }
        let mut scratch = [0_u64; 1024];
        for width in 17_usize..=100 {
            let mut karatsuba_result = [0_u64; 200];
            let mut schoolbook_result = [0_u64; 200];
            let double = width.checked_mul(2).unwrap_or(0);
            karatsuba(
                karatsuba_result.get_mut(..double).unwrap_or(&mut []),
                a.get(..width).unwrap_or(&[]),
                b.get(..width).unwrap_or(&[]),
                &mut scratch,
            )?;
            schoolbook(
                schoolbook_result.get_mut(..double).unwrap_or(&mut []),
                a.get(..width).unwrap_or(&[]),
                b.get(..width).unwrap_or(&[]),
            )?;
            assert_eq!(karatsuba_result, schoolbook_result, "width {width}");
        }
        let _ = Error::internal(0);
        Ok(())
    }
}
