//! Lane-structured Reed-Muller helpers: Hadamard transform and bit sums.

use pqcore_types::{Error, Result};

use crate::LANES;

const RM_BITS: usize = 128;
const DETAIL: u32 = 0x1204;

/// Adds two lane arrays.
fn lane_add(left: [i32; LANES], right: [i32; LANES]) -> [i32; LANES] {
    let mut out = [0_i32; LANES];
    for (slot, (l, r)) in out.iter_mut().zip(left.iter().zip(right.iter())) {
        *slot = l.wrapping_add(*r);
    }
    out
}

/// Subtracts two lane arrays.
fn lane_sub(left: [i32; LANES], right: [i32; LANES]) -> [i32; LANES] {
    let mut out = [0_i32; LANES];
    for (slot, (l, r)) in out.iter_mut().zip(left.iter().zip(right.iter())) {
        *slot = l.wrapping_sub(*r);
    }
    out
}

/// Applies the 128-point Hadamard transform in place over lane groups.
pub(crate) fn hadamard(values: &mut [i32; RM_BITS]) -> Result<()> {
    let mut current = *values;
    let mut next = [0_i32; RM_BITS];
    for _ in 0..7 {
        for group in 0..(64 / LANES) {
            let base = group.wrapping_mul(LANES);
            let mut even = [0_i32; LANES];
            let mut odd = [0_i32; LANES];
            for lane in 0..LANES {
                let index = base.wrapping_add(lane);
                if let Some(slot) = even.get_mut(lane) {
                    *slot = current.get(index.wrapping_mul(2)).copied().unwrap_or(0);
                }
                if let Some(slot) = odd.get_mut(lane) {
                    *slot = current
                        .get(index.wrapping_mul(2).wrapping_add(1))
                        .copied()
                        .unwrap_or(0);
                }
            }
            let sum = lane_add(even, odd);
            let difference = lane_sub(even, odd);
            for lane in 0..LANES {
                let index = base.wrapping_add(lane);
                if let Some(slot) = next.get_mut(index) {
                    *slot = sum.get(lane).copied().unwrap_or(0);
                }
                if let Some(slot) = next.get_mut(index.wrapping_add(64)) {
                    *slot = difference.get(lane).copied().unwrap_or(0);
                }
            }
        }
        current = next;
    }
    for (slot, value) in values.iter_mut().zip(current.iter()) {
        *slot = *value;
    }
    Ok(())
}

/// Sums the repeated Reed-Muller codeword copies into per-bit sums.
pub(crate) fn expand_and_sum(word: &[u8], sums: &mut [i32; RM_BITS]) -> Result<()> {
    if !word.len().is_multiple_of(16) {
        return Err(Error::invalid_length(DETAIL));
    }
    for slot in sums.iter_mut() {
        *slot = 0;
    }
    for block in word.as_chunks::<16>().0 {
        for (part, chunk) in block.as_chunks::<4>().0.iter().enumerate() {
            for group in 0..8_usize {
                let mut lane = [0_i32; LANES];
                for (offset, slot) in lane.iter_mut().enumerate() {
                    let bit = group.wrapping_mul(LANES).wrapping_add(offset);
                    let byte = chunk.get(bit / 8).copied().unwrap_or(0);
                    let bit_in_byte = 7_usize.wrapping_sub(bit % 8);
                    *slot = i32::from((byte >> bit_in_byte) & 1);
                }
                let base = part
                    .wrapping_mul(32)
                    .wrapping_add(group.wrapping_mul(LANES));
                for (offset, value) in lane.iter().enumerate() {
                    if let Some(slot) = sums.get_mut(base.wrapping_add(offset)) {
                        *slot = slot.wrapping_add(*value);
                    }
                }
            }
        }
    }
    Ok(())
}
