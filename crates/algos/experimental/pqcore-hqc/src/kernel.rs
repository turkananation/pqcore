//! Backend-neutral kernel for the HQC arithmetic.
//!
//! [`HqcKernel`] is the seam between the HQC engine and an arithmetic backend.
//! [`PortableHqcKernel`] is the scalar reference implementation; a SIMD or
//! hardware backend must return bit-identical results. The fixed-weight
//! samplers, the Reed-Solomon error locator, and the peak search are
//! deliberately not kernel operations: they are rejection- or
//! secret-branch driven and must not hide behind a vector interface.

use pqcore_secret::zeroize_volatile_u64;
use pqcore_types::{Error, Result};

use crate::gf256;
use crate::mul::{MulScratch, MulWork, vect_mul, vect_mul_with_scratch};
use crate::params::{Hqc128, Hqc192, Hqc256, HqcParams};
use crate::poly::truncate_bits;

const DETAIL_LENGTH: u32 = 0x0D01;

/// Arithmetic operations that a backend may accelerate.
///
/// Every method is allocation-free and must be bit-identical to the portable
/// reference for the same inputs.
pub trait HqcKernel {
    /// Multiplies two `n`-bit polynomials modulo `X^n - 1`.
    ///
    /// `out`, `left`, and `right` are `ceil(n / 8)` bytes of little-endian bit
    /// strings; unused high bits are zero.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::InvalidLength`] for a wrong encoded length.
    ///
    /// [`ErrorCode::InvalidLength`]: pqcore_types::error::ErrorCode::InvalidLength
    fn mul(&self, n: usize, out: &mut [u8], left: &[u8], right: &[u8]) -> Result<()>;

    /// Multiplies and keeps only the first `bits` bits of the product.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::InvalidLength`] for a wrong encoded length.
    ///
    /// [`ErrorCode::InvalidLength`]: pqcore_types::error::ErrorCode::InvalidLength
    fn mul_truncate(
        &self,
        n: usize,
        out: &mut [u8],
        left: &[u8],
        right: &[u8],
        bits: usize,
    ) -> Result<()>;

    /// XORs `other` into `target`; the lengths must match.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::InvalidLength`] for mismatched lengths.
    ///
    /// [`ErrorCode::InvalidLength`]: pqcore_types::error::ErrorCode::InvalidLength
    fn xor_assign(&self, target: &mut [u8], other: &[u8]) -> Result<()>;

    /// Rotates an `n`-bit vector left by `amount` bits.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::InvalidLength`] for a wrong encoded length.
    ///
    /// [`ErrorCode::InvalidLength`]: pqcore_types::error::ErrorCode::InvalidLength
    fn rotate(&self, n: usize, out: &mut [u8], input: &[u8], amount: usize) -> Result<()>;

    /// Applies the 128-point Hadamard transform in place.
    ///
    /// # Errors
    ///
    /// Returns an internal error only if an arithmetic invariant is violated.
    fn hadamard(&self, values: &mut [i32; 128]) -> Result<()>;

    /// Sums the repeated Reed-Muller codeword copies into per-bit sums.
    ///
    /// `word` is `rm_multiplicity * 16` bytes.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::InvalidLength`] unless `word` is a multiple of 16
    /// bytes.
    ///
    /// [`ErrorCode::InvalidLength`]: pqcore_types::error::ErrorCode::InvalidLength
    fn rm_expand_sum(&self, word: &[u8], sums: &mut [i32; 128]) -> Result<()>;

    /// Computes the `2 * t1` Reed-Solomon syndromes of a received word.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::InvalidLength`] for a wrong syndrome length.
    ///
    /// [`ErrorCode::InvalidLength`]: pqcore_types::error::ErrorCode::InvalidLength
    fn rs_syndromes(&self, received: &[u8], syndromes: &mut [u8], t1: usize) -> Result<()>;

    /// Multiplies two `n`-bit polynomials modulo `X^n - 1` using caller-owned scratch.
    ///
    /// Default implementation ignores `scratch` and calls [`Self::mul`].
    fn mul_with_work(
        &self,
        n: usize,
        out: &mut [u8],
        left: &[u8],
        right: &[u8],
        _scratch: &mut MulScratch,
    ) -> Result<()> {
        self.mul(n, out, left, right)
    }
}

/// Scalar portable implementation of [`HqcKernel`].
#[derive(Clone, Copy, Debug, Default)]
pub struct PortableHqcKernel;

impl PortableHqcKernel {
    /// Creates the portable kernel.
    pub const fn new() -> Self {
        Self
    }
}

struct WordBuffers<const WORDS: usize> {
    left: [u64; WORDS],
    right: [u64; WORDS],
    product: [u64; WORDS],
}

impl<const WORDS: usize> WordBuffers<WORDS> {
    const fn new() -> Self {
        Self {
            left: [0; WORDS],
            right: [0; WORDS],
            product: [0; WORDS],
        }
    }
}

impl<const WORDS: usize> Drop for WordBuffers<WORDS> {
    fn drop(&mut self) {
        zeroize_volatile_u64(&mut self.left);
        zeroize_volatile_u64(&mut self.right);
        zeroize_volatile_u64(&mut self.product);
    }
}

fn length_error() -> Error {
    Error::invalid_length(DETAIL_LENGTH)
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
            let shift = offset.wrapping_mul(8);
            // Infallible branchless narrowing: `& 0xFF` fits a byte, and
            // `u8::try_from` would branch on the secret-derived value.
            let byte = word
                .wrapping_shr(u32::try_from(shift).unwrap_or(0))
                .to_le_bytes()[0];
            if let Some(slot) = bytes.get_mut(index.wrapping_mul(8).wrapping_add(offset)) {
                *slot = byte;
            }
        }
    }
    Ok(())
}

/// One multiplication with buffers sized for `WORDS` 64-bit words.
///
/// `UNREDUCED` is `2 * WORDS` and `SCRATCH` is `4 * WORDS + 128`; they are
/// separate const parameters because stable Rust cannot compute array lengths
/// from a generic parameter. `n` must match the word count, so a dispatch arm
/// and a parameter set can never silently disagree.
///
/// `inline(never)` is a stack-budget decision: inlined, LLVM merges the three
/// instantiations into one frame sized for the largest set, which defeats the
/// per-set sizing entirely.
#[inline(never)]
fn mul_for<const WORDS: usize, const UNREDUCED: usize, const SCRATCH: usize>(
    n: usize,
    out: &mut [u8],
    left: &[u8],
    right: &[u8],
) -> Result<()> {
    if n.div_ceil(64) != WORDS {
        return Err(length_error());
    }
    let mut buffers = WordBuffers::<WORDS>::new();
    let mut work = MulWork::<UNREDUCED, SCRATCH>::new();
    let left_words = buffers.left.get_mut(..WORDS).ok_or_else(length_error)?;
    to_words(n, left, left_words)?;
    let right_words = buffers.right.get_mut(..WORDS).ok_or_else(length_error)?;
    to_words(n, right, right_words)?;
    let product = buffers.product.get_mut(..WORDS).ok_or_else(length_error)?;
    {
        let left_words = buffers.left.get(..WORDS).ok_or_else(length_error)?;
        let right_words = buffers.right.get(..WORDS).ok_or_else(length_error)?;
        vect_mul(n, product, left_words, right_words, &mut work)?;
    }
    from_words(n, product, out)
}

impl HqcKernel for PortableHqcKernel {
    fn mul(&self, n: usize, out: &mut [u8], left: &[u8], right: &[u8]) -> Result<()> {
        // One monomorphized copy per parameter set, plus a single-word path
        // for small vectors (the bounded Kani properties use n = 8). The
        // out-of-line copies own only their own buffers: there is no fallback
        // instantiation sized for the largest parameter set. `n` is public
        // metadata, never secret.
        if n <= 64 {
            mul_for::<1, 2, 132>(n, out, left, right)
        } else if n == Hqc128::N {
            mul_for::<277, 554, 1236>(n, out, left, right)
        } else if n == Hqc192::N {
            mul_for::<561, 1122, 2372>(n, out, left, right)
        } else if n == Hqc256::N {
            mul_for::<901, 1802, 3732>(n, out, left, right)
        } else {
            Err(length_error())
        }
    }

    fn mul_with_work(
        &self,
        n: usize,
        out: &mut [u8],
        left: &[u8],
        right: &[u8],
        scratch: &mut MulScratch,
    ) -> Result<()> {
        let words = n.div_ceil(64);
        if words > crate::mul::MAX_MUL_WORDS {
            return Err(length_error());
        }
        scratch.zeroize();
        {
            let left_words = scratch.left.get_mut(..words).ok_or_else(length_error)?;
            to_words(n, left, left_words)?;
        }
        {
            let right_words = scratch.right.get_mut(..words).ok_or_else(length_error)?;
            to_words(n, right, right_words)?;
        }
        {
            let left_words = scratch.left.get(..words).ok_or_else(length_error)?;
            let right_words = scratch.right.get(..words).ok_or_else(length_error)?;
            let product = scratch.product.get_mut(..words).ok_or_else(length_error)?;
            vect_mul_with_scratch(n, product, left_words, right_words, &mut scratch.work)?;
        }
        let product = scratch.product.get(..words).ok_or_else(length_error)?;
        from_words(n, product, out)
    }

    fn mul_truncate(
        &self,
        n: usize,
        out: &mut [u8],
        left: &[u8],
        right: &[u8],
        bits: usize,
    ) -> Result<()> {
        self.mul(n, out, left, right)?;
        truncate_bits(out, bits)
    }

    fn xor_assign(&self, target: &mut [u8], other: &[u8]) -> Result<()> {
        crate::poly::xor_assign(target, other)
    }

    fn rotate(&self, n: usize, out: &mut [u8], input: &[u8], amount: usize) -> Result<()> {
        if input.len() != n.div_ceil(8) || out.len() != n.div_ceil(8) {
            return Err(length_error());
        }
        crate::poly::zero(out);
        let shift = amount.checked_rem(n).unwrap_or(0);
        let offset = n.wrapping_sub(shift);
        for position in 0..n {
            let source = position.wrapping_add(offset).checked_rem(n).unwrap_or(0);
            let bit = crate::poly::get_bit(input, source);
            // Branchless set: `out` starts zeroed and `bit` is 0 or 1.
            let byte = out.get_mut(position / 8).ok_or_else(length_error)?;
            *byte |= bit.wrapping_shl(u32::try_from(position % 8).unwrap_or(0));
        }
        Ok(())
    }

    fn hadamard(&self, values: &mut [i32; 128]) -> Result<()> {
        let mut current = *values;
        let mut next = [0_i32; 128];
        for _ in 0..7 {
            let (low, high) = next.split_at_mut(64);
            for ((pair, low_slot), high_slot) in current
                .as_chunks::<2>()
                .0
                .iter()
                .zip(low.iter_mut())
                .zip(high.iter_mut())
            {
                let a = pair.first().copied().unwrap_or(0);
                let b = pair.get(1).copied().unwrap_or(0);
                *low_slot = a.wrapping_add(b);
                *high_slot = a.wrapping_sub(b);
            }
            current = next;
        }
        for (slot, value) in values.iter_mut().zip(current.iter()) {
            *slot = *value;
        }
        Ok(())
    }

    fn rm_expand_sum(&self, word: &[u8], sums: &mut [i32; 128]) -> Result<()> {
        if !word.len().is_multiple_of(16) {
            return Err(length_error());
        }
        for byte in sums.iter_mut() {
            *byte = 0;
        }
        for block in word.as_chunks::<16>().0 {
            for (part, chunk) in block.as_chunks::<4>().0.iter().enumerate() {
                for bit in 0..32_usize {
                    let byte = chunk.get(bit / 8).copied().unwrap_or(0);
                    let bit_in_byte = 7_usize.wrapping_sub(bit % 8);
                    let value = (byte >> bit_in_byte) & 1;
                    let position = part.wrapping_mul(32).wrapping_add(bit);
                    if let Some(slot) = sums.get_mut(position) {
                        *slot = slot.wrapping_add(i32::from(value));
                    }
                }
            }
        }
        Ok(())
    }

    fn rs_syndromes(&self, received: &[u8], syndromes: &mut [u8], t1: usize) -> Result<()> {
        if syndromes.len() != t1.checked_mul(2).ok_or_else(length_error)? {
            return Err(length_error());
        }
        for (index, syndrome) in syndromes.iter_mut().enumerate() {
            let exponent = u32::try_from(index.wrapping_add(1)).unwrap_or(0);
            let point = gf256::alpha_pow(exponent);
            let mut evaluation = received.first().copied().unwrap_or(0);
            let mut power = point;
            for byte in received.iter().skip(1) {
                evaluation ^= gf256::mul(*byte, power);
                power = gf256::mul(power, point);
            }
            *syndrome = evaluation;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::{HqcKernel, PortableHqcKernel};
    use crate::params::SHAPE_128;

    #[test]
    fn rotate_by_r_then_n_minus_r_restores() -> pqcore_types::Result<()> {
        let kernel = PortableHqcKernel::new();
        let n = SHAPE_128.n;
        let bytes = n.div_ceil(8);
        let mut input = [0_u8; 7205];
        for (index, byte) in input.iter_mut().take(bytes).enumerate() {
            *byte = u8::try_from(index.checked_rem(251).unwrap_or(0)).unwrap_or(0);
        }
        crate::poly::mask_last_byte(SHAPE_128, input.get_mut(..bytes).unwrap_or(&mut []))?;
        let mut rotated = [0_u8; 7205];
        let mut restored = [0_u8; 7205];
        kernel.rotate(
            n,
            rotated.get_mut(..bytes).unwrap_or(&mut []),
            input.get(..bytes).unwrap_or(&[]),
            1234,
        )?;
        kernel.rotate(
            n,
            restored.get_mut(..bytes).unwrap_or(&mut []),
            rotated.get(..bytes).unwrap_or(&[]),
            n.wrapping_sub(1234),
        )?;
        assert_eq!(restored, input);
        Ok(())
    }

    #[test]
    fn xor_assign_matches_byte_xor() -> pqcore_types::Result<()> {
        let kernel = PortableHqcKernel::new();
        let mut target = [0x5A_u8; 64];
        let other = [0xA5_u8; 64];
        kernel.xor_assign(&mut target, &other)?;
        assert!(target.iter().all(|byte| *byte == 0xFF));
        assert!(
            kernel
                .xor_assign(&mut target, other.get(..32).unwrap_or(&[]))
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn mul_truncate_zeroes_the_tail() -> pqcore_types::Result<()> {
        let kernel = PortableHqcKernel::new();
        let n = SHAPE_128.n;
        let bytes = n.div_ceil(8);
        let mut left = [0_u8; 7205];
        let mut right = [0_u8; 7205];
        if let Some(slot) = left.first_mut() {
            *slot = 0xFF;
        }
        if let Some(slot) = right.first_mut() {
            *slot = 0xFF;
        }
        let mut out = [0_u8; 7205];
        kernel.mul_truncate(
            n,
            out.get_mut(..bytes).unwrap_or(&mut []),
            left.get(..bytes).unwrap_or(&[]),
            right.get(..bytes).unwrap_or(&[]),
            100,
        )?;
        assert!(
            out.get(12..bytes)
                .unwrap_or(&[])
                .iter()
                .all(|byte| *byte == 0)
        );
        Ok(())
    }

    #[test]
    fn rm_expand_sum_rejects_non_multiple_of_sixteen() {
        let kernel = PortableHqcKernel::new();
        let mut sums = [0_i32; 128];
        assert!(kernel.rm_expand_sum(&[0_u8; 15], &mut sums).is_err());
    }

    #[test]
    fn rs_syndromes_of_a_codeword_are_zero() -> pqcore_types::Result<()> {
        let kernel = PortableHqcKernel::new();
        let shape = SHAPE_128;
        let message = [0x33_u8; 16];
        let mut codeword = [0_u8; 90];
        let word = codeword.get_mut(..shape.n1).unwrap_or(&mut []);
        crate::code::rs::encode(shape, word, &message)?;
        let mut syndromes = [0_u8; 58];
        let target = syndromes.get_mut(..2 * shape.t1).unwrap_or(&mut []);
        kernel.rs_syndromes(word, target, shape.t1)?;
        assert!(target.iter().all(|byte| *byte == 0));
        Ok(())
    }
}
