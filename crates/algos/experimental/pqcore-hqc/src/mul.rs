//! Cyclic polynomial multiplication over `GF(2)[X] / (X^n - 1)`.
//!
//! The portable backend is word-level Karatsuba with a schoolbook base case.
//! Multiplication is exact; the reduction folds the high half of the product
//! back with `X^n = 1`. All working buffers are zeroized on drop.

use pqcore_secret::zeroize_volatile_u64;
use pqcore_types::{Error, Result};

const DETAIL_LENGTH: u32 = 0x0C01;
const DETAIL_SCRATCH: u32 = 0x0C02;

/// Input size in words below which the schoolbook algorithm is used.
const KARATSUBA_THRESHOLD: usize = 16;

/// Scratch space for one multiplication.
///
/// Holds the unreduced double-length product and the Karatsuba workspace,
/// sized in 64-bit words for one parameter set. The buffers are
/// volatile-zeroized on drop.
///
/// `UNREDUCED` is twice the set's word count and `SCRATCH` is four times it
/// plus 128; both are separate const parameters because stable Rust cannot
/// compute array lengths from a generic parameter.
pub(crate) struct MulWork<const UNREDUCED: usize, const SCRATCH: usize> {
    unreduced: [u64; UNREDUCED],
    scratch: [u64; SCRATCH],
}

impl<const UNREDUCED: usize, const SCRATCH: usize> MulWork<UNREDUCED, SCRATCH> {
    /// Creates a zeroed workspace.
    pub(crate) const fn new() -> Self {
        Self {
            unreduced: [0; UNREDUCED],
            scratch: [0; SCRATCH],
        }
    }
}

impl<const UNREDUCED: usize, const SCRATCH: usize> Drop for MulWork<UNREDUCED, SCRATCH> {
    fn drop(&mut self) {
        zeroize_volatile_u64(&mut self.unreduced);
        zeroize_volatile_u64(&mut self.scratch);
    }
}

/// Max word count across HQC parameter sets (HQC-256).
pub(crate) const MAX_MUL_WORDS: usize = 901;
/// Max unreduced product words.
pub(crate) const MAX_MUL_UNREDUCED: usize = MAX_MUL_WORDS * 2;
/// Max Karatsuba scratch words.
pub(crate) const MAX_MUL_SCRATCH: usize = MAX_MUL_WORDS * 4 + 128;

/// Caller-owned scratch for polynomial multiplication (max-sized).
pub struct MulScratch {
    pub(crate) left: [u64; MAX_MUL_WORDS],
    pub(crate) right: [u64; MAX_MUL_WORDS],
    pub(crate) product: [u64; MAX_MUL_WORDS],
    pub(crate) work: MulWork<MAX_MUL_UNREDUCED, MAX_MUL_SCRATCH>,
}

impl MulScratch {
    /// Creates a zeroed scratch buffer.
    pub fn new() -> Self {
        Self {
            left: [0; MAX_MUL_WORDS],
            right: [0; MAX_MUL_WORDS],
            product: [0; MAX_MUL_WORDS],
            work: MulWork::new(),
        }
    }
    /// Volatile-zeroizes all scratch.
    pub fn zeroize(&mut self) {
        zeroize_volatile_u64(&mut self.left);
        zeroize_volatile_u64(&mut self.right);
        zeroize_volatile_u64(&mut self.product);
        // MulWork zeroizes on drop but we also need explicit; fields are private.
        // Recreate by overwriting through a fresh zeroed work.
        self.work = MulWork::new();
    }
}

impl Default for MulScratch {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for MulScratch {
    fn drop(&mut self) {
        self.zeroize();
    }
}

/// Multiplies two `n`-bit polynomials modulo `X^n - 1` using caller-owned scratch.
pub(crate) fn vect_mul_with_scratch(
    n_bits: usize,
    out: &mut [u64],
    left: &[u64],
    right: &[u64],
    work: &mut MulWork<MAX_MUL_UNREDUCED, MAX_MUL_SCRATCH>,
) -> Result<()> {
    let words = n_bits.div_ceil(64);
    if out.len() != words || left.len() != words || right.len() != words {
        return Err(length_error());
    }
    let double = words.checked_mul(2).ok_or(length_error())?;
    let product = work.unreduced.get_mut(..double).ok_or(length_error())?;
    karatsuba(product, left, right, &mut work.scratch)?;
    reduce(n_bits, out, product)
}

fn length_error() -> Error {
    Error::invalid_length(DETAIL_LENGTH)
}

/// Multiplies two `n`-bit polynomials modulo `X^n - 1`.
///
/// `out`, `left`, and `right` are `ceil(n / 64)` words of a little-endian bit
/// string; unused high bits of the inputs and the output are zero.
pub(crate) fn vect_mul<const UNREDUCED: usize, const SCRATCH: usize>(
    n_bits: usize,
    out: &mut [u64],
    left: &[u64],
    right: &[u64],
    work: &mut MulWork<UNREDUCED, SCRATCH>,
) -> Result<()> {
    let words = n_bits.div_ceil(64);
    if out.len() != words || left.len() != words || right.len() != words {
        return Err(length_error());
    }
    let double = words.checked_mul(2).ok_or(length_error())?;
    let MulWork { unreduced, scratch } = work;
    let product = unreduced.get_mut(..double).ok_or(length_error())?;
    karatsuba(product, left, right, scratch)?;
    reduce(n_bits, out, product)
}

/// Folds a double-length product modulo `X^n - 1`.
fn reduce(n_bits: usize, out: &mut [u64], product: &[u64]) -> Result<()> {
    let words = out.len();
    let double = words.checked_mul(2).ok_or(length_error())?;
    if product.len() < double {
        return Err(length_error());
    }
    let remainder = n_bits % 64;
    let shift = u32::try_from(remainder).map_err(|_| length_error())?;
    let inverse = 64_u32.wrapping_sub(shift);
    for index in 0..words {
        let low = *product.get(index).ok_or(length_error())?;
        let folded = if remainder == 0 {
            *product
                .get(index.wrapping_add(words))
                .ok_or(length_error())?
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
        let slot = out.get_mut(index).ok_or(length_error())?;
        *slot = low ^ folded;
    }
    let used = n_bits % 64;
    if used != 0 {
        let mask = 1_u64
            .checked_shl(u32::try_from(used).unwrap_or(0))
            .and_then(|value| value.checked_sub(1))
            .ok_or(length_error())?;
        let last = words.wrapping_sub(1);
        let slot = out.get_mut(last).ok_or(length_error())?;
        *slot &= mask;
    }
    Ok(())
}

/// Schoolbook carry-less multiplication into a double-length result.
fn schoolbook(result: &mut [u64], left: &[u64], right: &[u64]) -> Result<()> {
    let words = left.len();
    if right.len() != words || result.len() < words.checked_mul(2).ok_or(length_error())? {
        return Err(length_error());
    }
    for slot in result.iter_mut() {
        *slot = 0;
    }
    for (index, left_word) in left.iter().enumerate() {
        let target = result.get_mut(index..).ok_or(length_error())?;
        for bit in 0..64_u32 {
            let mask = 0_u64.wrapping_sub((left_word >> bit) & 1);
            for (slot, right_word) in target.iter_mut().zip(right.iter()) {
                *slot ^= right_word.wrapping_shl(bit) & mask;
            }
            if bit != 0 {
                let high = 64_u32.wrapping_sub(bit);
                for (slot, right_word) in target.iter_mut().skip(1).zip(right.iter()) {
                    *slot ^= right_word.wrapping_shr(high) & mask;
                }
            }
        }
    }
    Ok(())
}

/// Karatsuba multiplication into a double-length result.
fn karatsuba(result: &mut [u64], left: &[u64], right: &[u64], scratch: &mut [u64]) -> Result<()> {
    let words = left.len();
    if right.len() != words || result.len() != words.checked_mul(2).ok_or(length_error())? {
        return Err(length_error());
    }
    if words <= KARATSUBA_THRESHOLD {
        return schoolbook(result, left, right);
    }
    let half = words / 2;
    let upper = words.wrapping_sub(half);
    let (sums, rest) = scratch
        .split_at_mut_checked(upper.checked_mul(4).ok_or(length_error())?)
        .ok_or(Error::internal(DETAIL_SCRATCH))?;
    let (left_sum, tail) = sums.split_at_mut_checked(upper).ok_or(length_error())?;
    let (right_sum, middle) = tail.split_at_mut_checked(upper).ok_or(length_error())?;
    let (low, high) = result
        .split_at_mut_checked(half.checked_mul(2).ok_or(length_error())?)
        .ok_or(length_error())?;
    karatsuba(
        low,
        left.get(..half).ok_or(length_error())?,
        right.get(..half).ok_or(length_error())?,
        rest,
    )?;
    karatsuba(
        high,
        left.get(half..).ok_or(length_error())?,
        right.get(half..).ok_or(length_error())?,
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

/// Folds the middle product into the result: `result ^= (z1 + z0 + z2) * X^half`.
fn combine(result: &mut [u64], middle: &mut [u64], half: usize) -> Result<()> {
    let offset = half.checked_mul(2).ok_or(length_error())?;
    for (index, value) in middle.iter_mut().enumerate() {
        let low = if index < offset {
            result.get(index).copied().unwrap_or(0)
        } else {
            0
        };
        let high = result.get(offset.wrapping_add(index)).copied().unwrap_or(0);
        *value ^= low ^ high;
    }
    let target = result.get_mut(half..).ok_or(length_error())?;
    for (slot, value) in target.iter_mut().zip(middle.iter()) {
        *slot ^= *value;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{MulWork, karatsuba, schoolbook, vect_mul};
    use crate::params::MAX_WORDS;

    type MaxWork = MulWork<{ MAX_WORDS * 2 }, { MAX_WORDS * 4 + 128 }>;
    use pqcore_types::{Error, Result};

    const fn words(bits: usize) -> usize {
        bits.div_ceil(64)
    }

    fn set_bit(vector: &mut [u64], position: usize) -> Result<()> {
        let index = position.checked_div(64).unwrap_or(0);
        let bit = position.checked_rem(64).unwrap_or(0);
        let word = vector.get_mut(index).ok_or_else(|| Error::internal(0))?;
        *word |= 1_u64 << bit;
        Ok(())
    }

    fn toggle_bit(vector: &mut [u64], position: usize) -> Result<()> {
        let index = position.checked_div(64).unwrap_or(0);
        let bit = position.checked_rem(64).unwrap_or(0);
        let word = vector.get_mut(index).ok_or_else(|| Error::internal(0))?;
        *word ^= 1_u64 << bit;
        Ok(())
    }

    fn get_bit(vector: &[u64], position: usize) -> u64 {
        let index = position.checked_div(64).unwrap_or(0);
        let bit = position.checked_rem(64).unwrap_or(0);
        match vector.get(index) {
            Some(word) => (word >> bit) & 1,
            None => 0,
        }
    }

    fn fill(left: &mut [u64], right: &mut [u64]) {
        for (index, (a, b)) in left.iter_mut().zip(right.iter_mut()).enumerate() {
            *a = 0x9E37_79B9_7F4A_7C15_u64
                .wrapping_mul(u64::try_from(index).unwrap_or(0).wrapping_add(1));
            *b = 0xD1B5_4A32_D192_ED03_u64
                .rotate_left(u32::try_from(index.checked_rem(64).unwrap_or(0)).unwrap_or(0));
        }
    }

    #[test]
    fn karatsuba_matches_schoolbook() -> Result<()> {
        const W: usize = 40;
        let mut a = [0_u64; W];
        let mut b = [0_u64; W];
        fill(&mut a, &mut b);
        let mut karatsuba_result = [0_u64; 2 * W];
        let mut schoolbook_result = [0_u64; 2 * W];
        let mut scratch = [0_u64; 256];
        karatsuba(&mut karatsuba_result, &a, &b, &mut scratch)?;
        schoolbook(&mut schoolbook_result, &a, &b)?;
        assert_eq!(karatsuba_result, schoolbook_result);
        Ok(())
    }

    #[test]
    fn karatsuba_matches_schoolbook_for_many_sizes() -> Result<()> {
        let mut a = [0_u64; 128];
        let mut b = [0_u64; 128];
        fill(&mut a, &mut b);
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
        Ok(())
    }

    #[test]
    fn karatsuba_matches_schoolbook_at_hqc_size() -> Result<()> {
        const W: usize = 277;
        let mut a = [0_u64; W];
        let mut b = [0_u64; W];
        fill(&mut a, &mut b);
        let mut karatsuba_result = [0_u64; 2 * W];
        let mut schoolbook_result = [0_u64; 2 * W];
        let mut scratch = [0_u64; 4 * W + 128];
        karatsuba(&mut karatsuba_result, &a, &b, &mut scratch)?;
        schoolbook(&mut schoolbook_result, &a, &b)?;
        assert_eq!(karatsuba_result, schoolbook_result);
        Ok(())
    }

    #[test]
    fn monomials_rotate() -> Result<()> {
        const N: usize = 101;
        const COUNT: usize = words(N);
        let mut a = [0_u64; COUNT];
        let mut b = [0_u64; COUNT];
        let mut out = [0_u64; COUNT];
        let mut work = MaxWork::new();
        for left in [0_usize, 1, 63, 64, 99] {
            for right in [0_usize, 2, 65, 100] {
                for word in a.iter_mut().chain(b.iter_mut()).chain(out.iter_mut()) {
                    *word = 0;
                }
                set_bit(&mut a, left)?;
                set_bit(&mut b, right)?;
                vect_mul(N, &mut out, &a, &b, &mut work)?;
                let expected = left.wrapping_add(right).checked_rem(N).unwrap_or(0);
                for position in 0..N {
                    let value = get_bit(&out, position);
                    let want = u64::from(position == expected);
                    assert_eq!(value, want, "{left} * {right} at {position}");
                }
            }
        }
        Ok(())
    }

    #[test]
    fn multiplication_is_commutative() -> Result<()> {
        const N: usize = 733;
        const COUNT: usize = words(N);
        let mut a = [0_u64; COUNT];
        let mut b = [0_u64; COUNT];
        let mut first = [0_u64; COUNT];
        let mut second = [0_u64; COUNT];
        fill(&mut a, &mut b);
        let mut work = MaxWork::new();
        vect_mul(N, &mut first, &a, &b, &mut work)?;
        vect_mul(N, &mut second, &b, &a, &mut work)?;
        assert_eq!(first, second);
        Ok(())
    }

    #[test]
    fn multiplication_matches_bit_reference() -> Result<()> {
        const N: usize = 67;
        const COUNT: usize = words(N);
        let mut a = [0_u64; COUNT];
        let mut b = [0_u64; COUNT];
        let mut out = [0_u64; COUNT];
        let mut expected = [0_u64; COUNT];
        let mut work = MaxWork::new();
        if let Some(slot) = a.first_mut() {
            *slot = 0b1011_0101;
        }
        if let Some(slot) = b.first_mut() {
            *slot = 0b0110_1001;
        }
        for bit in 0..N {
            if get_bit(&b, bit) == 1 {
                for source in 0..N {
                    if get_bit(&a, source) == 1 {
                        toggle_bit(
                            &mut expected,
                            source.wrapping_add(bit).checked_rem(N).unwrap_or(0),
                        )?;
                    }
                }
            }
        }
        vect_mul(N, &mut out, &a, &b, &mut work)?;
        assert_eq!(out, expected);
        Ok(())
    }
}
