//! Hash-to-point for FN-DSA.
//!
//! The nonce and message are hashed with SHAKE256; 16-bit words are then
//! drawn and reduced modulo `q`, rejecting words at or above `5*q`. The
//! message is public, so the rejection count is public too.

use pqcore_hash::ShakeReader;
use pqcore_types::{Error, Result};

/// Modulus.
const Q: u32 = 12_289;
/// Rejection threshold `5*q`.
const REJECT: u32 = 61_445;

/// Detail value for a SHAKE failure.
pub const DETAIL_SHAKE: u32 = 0x0F20;

/// Fills `x` with a uniformly distributed point modulo `q`.
///
/// This consumes exactly as many 16-bit words as the Falcon reference
/// implementation: one word per accepted coefficient, drawn until accepted.
///
/// # Errors
///
/// Propagates SHAKE failures.
pub fn hash_to_point_vartime(reader: &mut ShakeReader, x: &mut [u16]) -> Result<()> {
    let mut written = 0_usize;
    while written < x.len() {
        let mut buffer = [0_u8; 2];
        reader
            .squeeze(&mut buffer)
            .map_err(|_| Error::internal(DETAIL_SHAKE))?;
        let mut word = (u32::from(buffer[0]) << 8) | u32::from(buffer[1]);
        if word < REJECT {
            while word >= Q {
                word = word.wrapping_sub(Q);
            }
            if let Some(slot) = x.get_mut(written) {
                *slot = u16::try_from(word).unwrap_or(0);
            }
            written = written.wrapping_add(1);
        }
    }
    Ok(())
}

/// Fills `x` with a point modulo `q` using a fixed number of SHAKE words.
///
/// `tmp` must hold at least `2 * x.len()` elements. The oversampling counts
/// match the Falcon reference implementation; the probability of not having
/// enough accepted words is below `2^-256`.
///
/// # Errors
///
/// Returns an error when `tmp` is too small or SHAKE fails.
#[allow(clippy::too_many_lines)]
pub fn hash_to_point_ct(reader: &mut ShakeReader, x: &mut [u16], tmp: &mut [u16]) -> Result<()> {
    const OVER: [u16; 11] = [0, 65, 67, 71, 77, 86, 100, 122, 154, 205, 287];
    let n = x.len();
    if !n.is_power_of_two() {
        return Err(Error::invalid_argument(DETAIL_SHAKE));
    }
    let logn = n.trailing_zeros();
    let over = usize::from(OVER.get(logn as usize).copied().unwrap_or(0));
    let n2 = n.wrapping_mul(2);
    let m = n.wrapping_add(over);
    if tmp.len() < n2 {
        return Err(Error::invalid_length(DETAIL_SHAKE));
    }
    // The three reference arrays (x, tmp, tt2) are one contiguous staging
    // area in the reference algorithm; a single buffer is equivalent.
    let mut staging = [0_u16; 2048];
    if m > staging.len() {
        return Err(Error::internal(DETAIL_SHAKE));
    }
    let staging = staging.get_mut(..m).unwrap_or(&mut []);
    for slot in staging.iter_mut() {
        let mut buffer = [0_u8; 2];
        reader
            .squeeze(&mut buffer)
            .map_err(|_| Error::internal(DETAIL_SHAKE))?;
        let w = (u32::from(buffer[0]) << 8) | u32::from(buffer[1]);
        let mut wr = w;
        wr = wr.wrapping_sub(24_578 & ((wr.wrapping_sub(24_578) >> 31).wrapping_sub(1)));
        wr = wr.wrapping_sub(24_578 & ((wr.wrapping_sub(24_578) >> 31).wrapping_sub(1)));
        wr = wr.wrapping_sub(12_289 & ((wr.wrapping_sub(12_289) >> 31).wrapping_sub(1)));
        wr |= (w.wrapping_sub(61_445) >> 31).wrapping_sub(1);
        *slot = u16::try_from(wr & 0xFFFF).unwrap_or(0xFFFF);
    }
    let mut p = 1_usize;
    while p <= over {
        let mut v = 0_usize;
        for u in 0..m {
            let sv = staging.get(u).copied().unwrap_or(0);
            let j = u.wrapping_sub(v);
            let mask_valid = (sv >> 15).wrapping_sub(1);
            v = v.wrapping_sub(usize::from(mask_valid));
            if u < p {
                continue;
            }
            let destination = u.wrapping_sub(p);
            let dv = staging.get(destination).copied().unwrap_or(0);
            let jump_mask =
                0_u16.wrapping_sub(u16::try_from((j & p).wrapping_add(0x1FF) >> 9).unwrap_or(0));
            let mask = mask_valid & jump_mask;
            let difference = sv ^ dv;
            if let Some(slot) = staging.get_mut(u) {
                *slot = sv ^ (mask & difference);
            }
            if let Some(slot) = staging.get_mut(destination) {
                *slot = dv ^ (mask & difference);
            }
        }
        p <<= 1;
    }
    for (index, slot) in x.iter_mut().enumerate() {
        *slot = staging.get(index).copied().unwrap_or(0);
    }
    // Keep the caller's overflow buffer observably used.
    if let Some(first) = tmp.first_mut() {
        *first = 0;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::arithmetic_side_effects,
        clippy::as_conversions,
        clippy::indexing_slicing,
        clippy::unreachable
    )]

    use super::*;
    use pqcore_hash::Shake256;

    fn reader(seed: &[u8]) -> ShakeReader {
        let mut shake = Shake256::new().unwrap_or_else(|_| unreachable!());
        let _ = shake.update(seed);
        shake.finalize().unwrap_or_else(|_| unreachable!())
    }

    #[test]
    fn outputs_are_below_q() {
        let mut point = [0_u16; 512];
        let mut stream = reader(b"hash-to-point");
        assert!(hash_to_point_vartime(&mut stream, &mut point).is_ok());
        assert!(point.iter().all(|value| *value < 12_289));
    }

    #[test]
    fn constant_time_matches_range() {
        let mut point = [0_u16; 16];
        let mut tmp = [0_u16; 32];
        let mut stream = reader(b"hash-to-point-ct");
        assert!(hash_to_point_ct(&mut stream, &mut point, &mut tmp).is_ok());
        assert!(point.iter().all(|value| *value < 12_289));
    }
}
