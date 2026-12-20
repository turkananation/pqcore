//! Lane-structured GF(2^8) arithmetic for the Reed-Solomon syndromes.

use pqcore_types::{Error, Result};

use crate::LANES;

/// Primitive element of the field.
const ALPHA: u8 = 0x03;
/// Multiplicative group order.
const ORDER: u32 = 255;
/// Low byte of `x^8 + x^4 + x^3 + x + 1`.
const REDUCTION: u32 = 0x1B;
const DETAIL: u32 = 0x1205;

/// Multiplies one field element by a scalar.
fn mul_scalar(left: u8, right: u8) -> u8 {
    let mut a = u32::from(left);
    let mut b = u32::from(right);
    let mut product = 0_u32;
    for _ in 0..8 {
        let mask = 0_u32.wrapping_sub(b & 1);
        product ^= a & mask;
        let high = a >> 7;
        a = (a.wrapping_shl(1) & 0xFF) ^ (REDUCTION & 0_u32.wrapping_sub(high));
        b >>= 1;
    }
    u8::try_from(product & 0xFF).unwrap_or(0)
}

/// Multiplies two lane arrays element-wise.
fn mul_pairs(left: [u8; LANES], right: [u8; LANES]) -> [u8; LANES] {
    let mut a = [0_u32; LANES];
    let mut b = [0_u32; LANES];
    for (index, value) in left.iter().enumerate() {
        if let Some(slot) = a.get_mut(index) {
            *slot = u32::from(*value);
        }
    }
    for (index, value) in right.iter().enumerate() {
        if let Some(slot) = b.get_mut(index) {
            *slot = u32::from(*value);
        }
    }
    let mut product = [0_u32; LANES];
    for _ in 0..8 {
        for lane in 0..LANES {
            let bit = b.get(lane).copied().unwrap_or(0) & 1;
            let mask = 0_u32.wrapping_sub(bit);
            if let (Some(slot), Some(value)) = (product.get_mut(lane), a.get(lane)) {
                *slot ^= value & mask;
            }
        }
        for value in a.iter_mut() {
            let high = *value >> 7;
            *value = (value.wrapping_shl(1) & 0xFF) ^ (REDUCTION & 0_u32.wrapping_sub(high));
        }
        for value in b.iter_mut() {
            *value >>= 1;
        }
    }
    let mut out = [0_u8; LANES];
    for (slot, value) in out.iter_mut().zip(product.iter()) {
        *slot = u8::try_from(value & 0xFF).unwrap_or(0);
    }
    out
}

/// Returns `alpha^exponent` for a public exponent.
fn alpha_pow(exponent: u32) -> u8 {
    let mut result = 1_u8;
    let mut base = ALPHA;
    let mut remaining = exponent.checked_rem(ORDER).unwrap_or(0);
    for _ in 0..8 {
        let mask = 0_u8.wrapping_sub(u8::from((remaining & 1) == 1));
        let product = mul_scalar(result, base);
        result = (result & !mask) | (product & mask);
        base = mul_scalar(base, base);
        remaining >>= 1;
    }
    result
}

/// Computes the `2 * t1` syndromes of a received word.
pub(crate) fn syndromes(received: &[u8], syndromes: &mut [u8], t1: usize) -> Result<()> {
    if syndromes.len() != t1.checked_mul(2).ok_or(Error::invalid_length(DETAIL))? {
        return Err(Error::invalid_length(DETAIL));
    }
    for (index, slot) in syndromes.iter_mut().enumerate() {
        let point = alpha_pow(u32::try_from(index.wrapping_add(1)).unwrap_or(0));
        let mut evaluation = received.first().copied().unwrap_or(0);
        let point2 = mul_scalar(point, point);
        let point3 = mul_scalar(point2, point);
        let point4 = mul_scalar(point3, point);
        let mut powers = [point, point2, point3, point4];
        let body = received.get(1..).unwrap_or(&[]);
        let (chunks, remainder) = body.as_chunks::<LANES>();
        for chunk in chunks.iter() {
            let mut lane = [0_u8; LANES];
            for (lane_slot, value) in lane.iter_mut().zip(chunk.iter()) {
                *lane_slot = *value;
            }
            let products = mul_pairs(lane, powers);
            for value in products.iter() {
                evaluation ^= *value;
            }
            powers = mul_pairs(powers, [point4; LANES]);
        }
        for (offset, byte) in remainder.iter().enumerate() {
            let position = chunks
                .len()
                .wrapping_mul(LANES)
                .wrapping_add(1)
                .wrapping_add(offset);
            let exponent = u32::try_from(index.wrapping_add(1))
                .unwrap_or(0)
                .wrapping_mul(u32::try_from(position).unwrap_or(0))
                .checked_rem(ORDER)
                .unwrap_or(0);
            evaluation ^= mul_scalar(*byte, alpha_pow(exponent));
        }
        *slot = evaluation;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{mul_pairs, mul_scalar};
    use pqcore_hqc::{Hqc128, HqcKernel, HqcParams, PortableHqcKernel};
    use pqcore_types::Result;

    #[test]
    fn lane_multiply_matches_scalar() {
        for a in [0_u8, 1, 2, 0x1B, 0x80, 0xFF] {
            for b in [0_u8, 3, 0x11, 0xAB, 0xFF] {
                let lanes = mul_pairs([a; 4], [b; 4]);
                for value in lanes {
                    assert_eq!(value, mul_scalar(a, b));
                }
            }
        }
    }

    #[test]
    fn syndromes_match_the_portable_kernel() -> Result<()> {
        let portable = PortableHqcKernel::new();
        let mut received = [0_u8; 8];
        for (index, byte) in received.iter_mut().enumerate() {
            *byte = u8::try_from(index.wrapping_mul(37).wrapping_add(5)).unwrap_or(0);
        }
        let mut expected = [0_u8; 6];
        let mut actual = [0_u8; 6];
        portable.rs_syndromes(&received, &mut expected, 3)?;
        super::syndromes(&received, &mut actual, 3)?;
        assert_eq!(expected, actual, "received len {}", Hqc128::N1);
        Ok(())
    }
}
