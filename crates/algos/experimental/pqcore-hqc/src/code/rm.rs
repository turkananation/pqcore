//! First-order Reed-Muller `RM(1, 7)` encoding and duplicated decoding.

use pqcore_ct::{lt_mask_u32, mask_u32, select_u32};
use pqcore_secret::zeroize_volatile_i32;
use pqcore_types::{Error, Result};

use crate::kernel::HqcKernel;
use crate::params::Shape;

const DETAIL_LENGTH: u32 = 0x0E01;

/// Length of one `RM(1, 7)` codeword in bits.
const RM_BITS: usize = 128;

/// Length of one `RM(1, 7)` codeword in bytes.
const RM_BYTES: usize = 16;

fn length_error() -> Error {
    Error::invalid_length(DETAIL_LENGTH)
}

/// Returns an all-ones or all-zero mask for one bit of a byte.
fn bit_mask(message: u8, bit: u32) -> u32 {
    0_u32.wrapping_sub(u32::from((message >> bit) & 1))
}

/// Encodes one byte with the `RM(1, 7)` generator matrix.
pub(crate) fn encode_byte(message: u8) -> [u8; RM_BYTES] {
    let mut first = bit_mask(message, 7);
    first ^= bit_mask(message, 0) & 0x5555_5555;
    first ^= bit_mask(message, 1) & 0x3333_3333;
    first ^= bit_mask(message, 2) & 0x0F0F_0F0F;
    first ^= bit_mask(message, 3) & 0xFF00_FF00;
    first ^= bit_mask(message, 4) & 0xFFFF_0000;
    let mut words = [0_u32; 4];
    if let Some(slot) = words.get_mut(0) {
        *slot = first;
    }
    first ^= bit_mask(message, 5);
    if let Some(slot) = words.get_mut(1) {
        *slot = first;
    }
    first ^= bit_mask(message, 6);
    if let Some(slot) = words.get_mut(3) {
        *slot = first;
    }
    first ^= bit_mask(message, 5);
    if let Some(slot) = words.get_mut(2) {
        *slot = first;
    }
    let mut encoded = [0_u8; RM_BYTES];
    for (chunk, word) in encoded.as_chunks_mut::<4>().0.iter_mut().zip(words.iter()) {
        for (slot, value) in chunk.iter_mut().zip(word.to_le_bytes().iter()) {
            *slot = *value;
        }
    }
    encoded
}

/// Encodes `message` (one byte per Reed-Solomon symbol) with the duplicated code.
pub(crate) fn duplicated_encode(shape: Shape, codeword: &mut [u8], message: &[u8]) -> Result<()> {
    if codeword.len() != shape.n1n2_bytes || message.len() != shape.n1 {
        return Err(length_error());
    }
    for (index, byte) in message.iter().enumerate() {
        let block = encode_byte(*byte);
        let start = index.checked_mul(shape.n2_bytes).ok_or_else(length_error)?;
        for copy in 0..shape.rm_multiplicity {
            let offset = start
                .checked_add(copy.checked_mul(RM_BYTES).ok_or_else(length_error)?)
                .ok_or_else(length_error)?;
            let target = codeword
                .get_mut(offset..offset.checked_add(RM_BYTES).ok_or_else(length_error)?)
                .ok_or_else(length_error)?;
            for (slot, value) in target.iter_mut().zip(block.iter()) {
                *slot = *value;
            }
        }
    }
    Ok(())
}

/// Returns the index of the largest-magnitude coefficient (smallest index on ties).
///
/// The scan is branchless: every update is masked.
pub(crate) fn find_peaks(coefficients: &[i32; RM_BITS]) -> u8 {
    let mut peak_magnitude = 0_u32;
    let mut peak_bits = 0_u32;
    let mut peak_position = 0_u32;
    for (index, coefficient) in coefficients.iter().enumerate() {
        let value = *coefficient;
        let magnitude = value.unsigned_abs();
        let mask = lt_mask_u32(peak_magnitude, magnitude);
        peak_magnitude = select_u32(mask, magnitude, peak_magnitude);
        let value_bits = u32::from_ne_bytes(value.to_ne_bytes());
        peak_bits = select_u32(mask, value_bits, peak_bits);
        let position = u32::try_from(index).unwrap_or(0);
        peak_position = select_u32(mask, position, peak_position);
    }
    let peak_value = i32::from_ne_bytes(peak_bits.to_ne_bytes());
    let positive = mask_u32(peak_value > 0) & 0x80;
    u8::try_from(peak_position | positive).unwrap_or(0)
}

/// Hadamard working set, zeroized on drop.
struct Sums([i32; RM_BITS]);

impl Drop for Sums {
    fn drop(&mut self) {
        zeroize_volatile_i32(&mut self.0);
    }
}

/// Decodes one duplicated block into one message byte.
pub(crate) fn decode_block<K: HqcKernel>(kernel: &K, duplicated: &[u8]) -> Result<u8> {
    let mut sums = Sums([0; RM_BITS]);
    kernel.rm_expand_sum(duplicated, &mut sums.0)?;
    kernel.hadamard(&mut sums.0)?;
    let multiplicity = duplicated.len() / RM_BYTES;
    let correction = i32::try_from(64_usize.wrapping_mul(multiplicity)).unwrap_or(0);
    if let Some(first) = sums.0.first_mut() {
        *first = first.wrapping_sub(correction);
    }
    Ok(find_peaks(&sums.0))
}

/// Decodes a duplicated Reed-Muller word into `n1` message bytes.
pub(crate) fn duplicated_decode<K: HqcKernel>(
    kernel: &K,
    shape: Shape,
    message: &mut [u8],
    codeword: &[u8],
) -> Result<()> {
    if codeword.len() != shape.n1n2_bytes || message.len() != shape.n1 {
        return Err(length_error());
    }
    for (index, slot) in message.iter_mut().enumerate() {
        let start = index.checked_mul(shape.n2_bytes).ok_or_else(length_error)?;
        let end = start.checked_add(shape.n2_bytes).ok_or_else(length_error)?;
        let block = codeword.get(start..end).ok_or_else(length_error)?;
        *slot = decode_block(kernel, block)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{decode_block, encode_byte};
    use crate::kernel::PortableHqcKernel;
    use crate::params::SHAPE_128;

    #[test]
    fn encoding_matches_the_generator_matrix() {
        // Row i of the RM(1, 7) generator matrix for message bit 7 - i.
        let rows: [[u8; 16]; 8] = [
            [0xFF; 16],
            [
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
                0xFF, 0xFF,
            ],
            [
                0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF,
                0xFF, 0xFF,
            ],
            [
                0x00, 0x00, 0xFF, 0xFF, 0x00, 0x00, 0xFF, 0xFF, 0x00, 0x00, 0xFF, 0xFF, 0x00, 0x00,
                0xFF, 0xFF,
            ],
            [
                0x00, 0xFF, 0x00, 0xFF, 0x00, 0xFF, 0x00, 0xFF, 0x00, 0xFF, 0x00, 0xFF, 0x00, 0xFF,
                0x00, 0xFF,
            ],
            [0x0F; 16],
            [0x33; 16],
            [0x55; 16],
        ];
        for message in [0_u8, 1, 0x80, 0xA5, 0xFF] {
            let encoded = encode_byte(message);
            let mut expected = [0_u8; 16];
            for (row_index, row) in rows.iter().enumerate() {
                let bit = 7_usize.wrapping_sub(row_index);
                if (message >> bit) & 1 == 1 {
                    for (slot, value) in expected.iter_mut().zip(row.iter()) {
                        *slot ^= *value;
                    }
                }
            }
            assert_eq!(encoded, expected, "message {message:#04x}");
        }
    }

    #[test]
    fn duplicated_blocks_roundtrip() -> pqcore_types::Result<()> {
        let kernel = PortableHqcKernel::new();
        let shape = SHAPE_128;
        for message in [0_u8, 1, 0x5A, 0xFF] {
            let mut block = [0_u8; 80];
            let single = encode_byte(message);
            let target = block
                .get_mut(..shape.n2_bytes)
                .ok_or_else(|| pqcore_types::Error::internal(0))?;
            for copy in target.as_chunks_mut::<16>().0.iter_mut() {
                copy.copy_from_slice(&single);
            }
            let decoded = decode_block(&kernel, target)?;
            assert_eq!(decoded, message);
        }
        Ok(())
    }
}
