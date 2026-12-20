//! Byte-oriented binary vectors and the HQC samplers.
//!
//! A vector is a little-endian bit string: bit `i` lives in byte `i / 8` at
//! position `i % 8`. This matches the byte encoding of the HQC specification
//! independently of host endianness.

use pqcore_ct::{eq_mask_u32, lt_mask_u32};
use pqcore_hash::ShakeReader;
use pqcore_secret::{SecretBytes, zeroize_volatile_u32};
use pqcore_types::{Error, Result};

use crate::params::{MAX_OMEGA_R, Shape};

/// Largest encoded vector in bytes (HQC-256).
pub(crate) const MAX_VEC_BYTES: usize = 7205;

/// Number of random bytes consumed by the non-rejecting support sampler.
pub(crate) const SAMPLE_BYTES: usize = MAX_OMEGA_R * 4;

const DETAIL_SHAPE: u32 = 0x0B01;
const DETAIL_LENGTH: u32 = 0x0B02;
const DETAIL_XOF: u32 = 0x0B03;

/// Support set of the fixed-weight samplers, zeroized on drop.
pub(crate) struct Support([u32; MAX_OMEGA_R]);

impl Support {
    /// Creates an empty support.
    pub(crate) const fn new() -> Self {
        Self([0; MAX_OMEGA_R])
    }
}

impl Drop for Support {
    fn drop(&mut self) {
        zeroize_volatile_u32(&mut self.0);
    }
}

/// Returns the internal invariant error for a mismatched shape.
pub(crate) const fn shape_error() -> Error {
    Error::internal(DETAIL_SHAPE)
}

/// Copies `source` into `destination`, which must have the same length.
pub(crate) fn copy_into(destination: &mut [u8], source: &[u8]) -> Result<()> {
    if destination.len() != source.len() {
        return Err(Error::invalid_length(DETAIL_LENGTH));
    }
    for (target, value) in destination.iter_mut().zip(source.iter()) {
        *target = *value;
    }
    Ok(())
}

/// Fills `destination` with zeros.
pub(crate) fn zero(destination: &mut [u8]) {
    for byte in destination.iter_mut() {
        *byte = 0;
    }
}

/// XORs `other` into `target`; both slices must have the same length.
pub(crate) fn xor_assign(target: &mut [u8], other: &[u8]) -> Result<()> {
    if target.len() != other.len() {
        return Err(Error::invalid_length(DETAIL_LENGTH));
    }
    for (target_byte, other_byte) in target.iter_mut().zip(other.iter()) {
        *target_byte ^= *other_byte;
    }
    Ok(())
}

/// Returns one bit of a vector, or `0` beyond its length.
pub(crate) fn get_bit(vector: &[u8], position: usize) -> u8 {
    let byte_index = position / 8;
    let bit_index = position % 8;
    match vector.get(byte_index) {
        Some(byte) => (byte >> bit_index) & 1,
        None => 0,
    }
}

/// Sets one bit of a vector.
pub(crate) fn set_bit(vector: &mut [u8], position: usize) -> Result<()> {
    let byte_index = position / 8;
    let bit_index = position % 8;
    let shift = u32::try_from(bit_index).map_err(|_| shape_error())?;
    let byte = vector.get_mut(byte_index).ok_or(shape_error())?;
    *byte |= 1_u8.wrapping_shl(shift);
    Ok(())
}

/// Masks the unused high bits of the last byte of an `n`-bit vector.
pub(crate) fn mask_last_byte(shape: Shape, vector: &mut [u8]) -> Result<()> {
    let last = shape.n.div_ceil(8).wrapping_sub(1);
    let used = shape.n % 8;
    if used == 0 {
        return Ok(());
    }
    let shift = u32::try_from(used).map_err(|_| shape_error())?;
    let mask = 1_u8
        .checked_shl(shift)
        .and_then(|value| value.checked_sub(1))
        .ok_or(shape_error())?;
    let byte = vector.get_mut(last).ok_or(shape_error())?;
    *byte &= mask;
    Ok(())
}

/// Zeroes every bit at or beyond `bits` in a vector.
pub(crate) fn truncate_bits(vector: &mut [u8], bits: usize) -> Result<()> {
    let full = bits / 8;
    let remainder = bits % 8;
    if full > vector.len() {
        return Err(Error::invalid_length(DETAIL_LENGTH));
    }
    if let Some(tail) = vector.get_mut(full..) {
        zero(tail);
    }
    if remainder != 0 {
        let shift = u32::try_from(remainder).map_err(|_| shape_error())?;
        let mask = 1_u8
            .checked_shl(shift)
            .and_then(|value| value.checked_sub(1))
            .ok_or(shape_error())?;
        let byte = vector.get_mut(full).ok_or(shape_error())?;
        *byte &= mask;
    }
    Ok(())
}

/// Returns `1` when the two byte strings differ and `0` when they are equal.
///
/// The comparison does not exit early. Length inequality is a public error and
/// is reported as a difference.
pub(crate) fn differ(left: &[u8], right: &[u8]) -> u8 {
    if left.len() != right.len() {
        return 1;
    }
    let mut difference = 0_u8;
    for (left_byte, right_byte) in left.iter().zip(right.iter()) {
        difference |= left_byte ^ right_byte;
    }
    let nonzero = (difference | difference.wrapping_neg()) >> 7;
    nonzero & 1
}

/// Samples a uniform vector in `R` from the XOF and masks the unused bits.
pub(crate) fn sample_vect(reader: &mut ShakeReader, shape: Shape, out: &mut [u8]) -> Result<()> {
    let size = shape.n.div_ceil(8);
    let target = out.get_mut(..size).ok_or(shape_error())?;
    reader
        .squeeze(target)
        .map_err(|_| Error::internal(DETAIL_XOF))?;
    mask_last_byte(shape, out)
}

/// Writes a support set into a bit vector.
pub(crate) fn write_support(vector: &mut [u8], support: &[u32], weight: usize) -> Result<()> {
    for position in support.iter().take(weight) {
        let index = usize::try_from(*position).map_err(|_| shape_error())?;
        set_bit(vector, index)?;
    }
    Ok(())
}

/// Reduces `value` modulo `modulus` using Barrett reduction.
fn barrett_reduce(value: u32, modulus: u32, multiplier: u64) -> u32 {
    let quotient = (u64::from(value).wrapping_mul(multiplier)) >> 32;
    let product = u32::try_from(quotient.wrapping_mul(u64::from(modulus)) & u64::from(u32::MAX))
        .unwrap_or(u32::MAX);
    let remainder = value.wrapping_sub(product);
    let difference = remainder.wrapping_sub(modulus);
    let below = (difference >> 31) ^ 1;
    let mask = 0_u32.wrapping_sub(below);
    remainder.wrapping_sub(mask & modulus)
}

/// Samples a uniform support of `weight` distinct positions in `[0, n)`.
///
/// This is the rejection sampler of the specification: the loop count depends
/// on the secret XOF output. It is used only during key generation.
pub(crate) fn sample_support1(
    reader: &mut ShakeReader,
    shape: Shape,
    support: &mut Support,
    weight: usize,
) -> Result<()> {
    let modulus = u32::try_from(shape.n).map_err(|_| shape_error())?;
    let multiplier = (1_u64 << 32)
        .checked_div(u64::from(modulus))
        .ok_or(shape_error())?;
    let mut candidate_bytes = [0_u8; 3];
    let mut index = 0_usize;
    while index < weight {
        reader
            .squeeze(&mut candidate_bytes)
            .map_err(|_| Error::internal(DETAIL_XOF))?;
        let candidate = u32::from(candidate_bytes[0])
            | (u32::from(candidate_bytes[1]) << 8)
            | (u32::from(candidate_bytes[2]) << 16);
        let accept = lt_mask_u32(candidate, shape.rejection_threshold) & 1;
        let reduced = barrett_reduce(candidate, modulus, multiplier);
        let mut found = 0_u32;
        for previous in support.0.iter().take(index) {
            found |= eq_mask_u32(*previous, reduced) & 1;
        }
        let accept = accept & (found ^ 1);
        let slot = support.0.get_mut(index).ok_or(shape_error())?;
        *slot = reduced;
        index = index.wrapping_add(usize::try_from(accept).unwrap_or(0));
    }
    Ok(())
}

/// Samples a support of `weight` distinct positions using Lemire sampling.
///
/// Every loop has a fixed bound; the sampler does not branch on secret data.
/// It is used only during encapsulation.
pub(crate) fn sample_support2(
    reader: &mut ShakeReader,
    shape: Shape,
    support: &mut Support,
    weight: usize,
) -> Result<()> {
    let mut random = SecretBytes::<SAMPLE_BYTES>::zeroed();
    let request = weight.checked_mul(4).ok_or_else(shape_error)?;
    let target = random
        .as_mut_secret_slice()
        .get_mut(..request)
        .ok_or_else(shape_error)?;
    reader
        .squeeze(target)
        .map_err(|_| Error::internal(DETAIL_XOF))?;
    for index in 0..weight {
        let offset = index.wrapping_mul(4);
        let quad = random
            .as_secret_slice()
            .get(offset..offset.wrapping_add(4))
            .ok_or_else(shape_error)?;
        let [b0, b1, b2, b3] = match quad {
            [b0, b1, b2, b3] => [*b0, *b1, *b2, *b3],
            _ => return Err(shape_error()),
        };
        let value = u64::from(u32::from_le_bytes([b0, b1, b2, b3]));
        let span = u64::try_from(shape.n.wrapping_sub(index)).map_err(|_| shape_error())?;
        let scaled = (value.wrapping_mul(span)) >> 32;
        let position = u32::try_from(index)
            .map_err(|_| shape_error())?
            .wrapping_add(u32::try_from(scaled).unwrap_or(0));
        let slot = support.0.get_mut(index).ok_or_else(shape_error)?;
        *slot = position;
    }
    let mut index = weight.wrapping_sub(1);
    while index > 0 {
        index = index.wrapping_sub(1);
        let mut found = 0_u32;
        let current = *support.0.get(index).ok_or_else(shape_error)?;
        for later in support.0.iter().take(weight).skip(index.wrapping_add(1)) {
            found |= eq_mask_u32(*later, current) & 1;
        }
        let mask = 0_u32.wrapping_sub(found);
        let replacement = u32::try_from(index).map_err(|_| shape_error())?;
        let slot = support.0.get_mut(index).ok_or_else(shape_error)?;
        *slot = (replacement & mask) | (*slot & !mask);
    }
    Ok(())
}

/// Samples a uniform fixed-weight vector (rejection sampler).
pub(crate) fn sample_fixed_weight1(
    reader: &mut ShakeReader,
    shape: Shape,
    weight: usize,
    out: &mut [u8],
) -> Result<()> {
    let mut support = Support::new();
    sample_support1(reader, shape, &mut support, weight)?;
    write_support(out, &support.0, weight)
}

/// Samples a fixed-weight vector using the non-rejecting sampler.
pub(crate) fn sample_fixed_weight2(
    reader: &mut ShakeReader,
    shape: Shape,
    weight: usize,
    out: &mut [u8],
) -> Result<()> {
    let mut support = Support::new();
    sample_support2(reader, shape, &mut support, weight)?;
    write_support(out, &support.0, weight)
}

/// Returns the Hamming weight of a vector.
#[cfg(test)]
pub(crate) fn weight(vector: &[u8]) -> usize {
    vector
        .iter()
        .map(|byte| usize::try_from(byte.count_ones()).unwrap_or(0))
        .sum()
}
