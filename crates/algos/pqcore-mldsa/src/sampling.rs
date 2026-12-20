//! ML-DSA sampling (FIPS 204 Algorithms 27, 28, and 32 to 34, used by the
//! key generation and signing procedures in Algorithms 6 and 7).
//!
//! Rejection loops branch on XOF output. For `ExpandA` the seed is public; for
//! secret-key and mask expansion the loop count is a rejection-sampling
//! artifact of a uniform stream. This matches the specification and is listed
//! in the variable-time inventory rather than hidden.

use pqcore_hash::{Shake128, Shake256};
use pqcore_secret::{SecretBytes, zeroize_volatile_i32};
use pqcore_types::error::{Error, Result};

use crate::ntt::{N, Poly};
use crate::reduce::Q;

const DETAIL_LENGTH: u32 = 0x0111;
const DETAIL_ETA: u32 = 0x0112;
const DETAIL_PARAMETER: u32 = 0x0113;

fn low_i32(value: u64) -> i32 {
    let [b0, b1, b2, b3, _, _, _, _] = value.to_le_bytes();
    i32::from_le_bytes([b0, b1, b2, b3])
}

fn write_nonce(input: &mut [u8], offset: usize, nonce: u16) -> Result<()> {
    let [low, high] = nonce.to_le_bytes();
    let low_slot = input
        .get_mut(offset)
        .ok_or(Error::internal(DETAIL_LENGTH))?;
    *low_slot = low;
    let high_slot = input
        .get_mut(offset.wrapping_add(1))
        .ok_or(Error::internal(DETAIL_LENGTH))?;
    *high_slot = high;
    Ok(())
}

/// Samples one matrix polynomial `RejNTTPoly(rho || column || row)`.
///
/// # Errors
///
/// Propagates hash failures.
pub fn rej_ntt_poly(rho: &[u8; 32], column: u8, row: u8) -> Result<Poly> {
    let mut input = [0_u8; 34];
    input
        .get_mut(..32)
        .ok_or(Error::internal(DETAIL_LENGTH))?
        .copy_from_slice(rho);
    if let Some(slot) = input.get_mut(32) {
        *slot = column;
    }
    if let Some(slot) = input.get_mut(33) {
        *slot = row;
    }
    let mut hasher = Shake128::new()?;
    hasher.update(&input)?;
    let mut reader = hasher.finalize()?;
    let mut poly = [0_i32; N];
    let mut count = 0_usize;
    while count < N {
        let mut chunk = [0_u8; 3];
        reader.squeeze(&mut chunk)?;
        let [b0, b1, b2] = chunk;
        let value =
            u32::from(b0) | u32::from(b1).wrapping_shl(8) | u32::from(b2 & 0x7F).wrapping_shl(16);
        if value < Q {
            if let Some(slot) = poly.get_mut(count) {
                *slot = low_i32(u64::from(value));
            }
            count = count.wrapping_add(1);
        }
    }
    Ok(poly)
}

/// Maps one half-byte to a centered coefficient, or `None` on rejection.
pub(crate) fn eta_coefficient(half: u8, eta: u32) -> Result<Option<i32>> {
    match eta {
        2 => {
            if half >= 15 {
                return Ok(None);
            }
            let wide = u32::from(half);
            let reduced =
                wide.wrapping_sub(wide.wrapping_mul(205).wrapping_shr(10).wrapping_mul(5));
            Ok(Some(2_i32.wrapping_sub(low_i32(u64::from(reduced)))))
        }
        4 => {
            if half >= 9 {
                return Ok(None);
            }
            Ok(Some(4_i32.wrapping_sub(i32::from(half))))
        }
        _ => Err(Error::invalid_argument(DETAIL_ETA)),
    }
}

/// Samples one secret polynomial `RejBoundedPoly(rho' || nonce, eta)`.
///
/// # Errors
///
/// Rejects unsupported `eta` and propagates hash failures.
pub fn rej_bounded_poly(seed: &[u8; 64], nonce: u16, eta: u32) -> Result<Poly> {
    if eta != 2 && eta != 4 {
        return Err(Error::invalid_argument(DETAIL_ETA));
    }
    let mut input = SecretBytes::<66>::zeroed();
    input
        .as_mut_secret_slice()
        .get_mut(..64)
        .ok_or(Error::internal(DETAIL_LENGTH))?
        .copy_from_slice(seed);
    write_nonce(input.as_mut_secret_slice(), 64, nonce)?;
    let mut hasher = Shake256::new()?;
    hasher.update(input.as_secret_slice())?;
    let mut reader = hasher.finalize()?;
    let mut poly = [0_i32; N];
    let result = (|| -> Result<()> {
        let mut count = 0_usize;
        while count < N {
            let mut byte = [0_u8; 1];
            reader.squeeze(&mut byte)?;
            let value = byte.first().copied().unwrap_or(0);
            for half in [value & 0x0F, value.wrapping_shr(4)] {
                if count >= N {
                    break;
                }
                if let Some(coefficient) = eta_coefficient(half, eta)?
                    && let Some(slot) = poly.get_mut(count)
                {
                    *slot = coefficient;
                    count = count.wrapping_add(1);
                }
            }
        }
        Ok(())
    })();
    if result.is_err() {
        zeroize_volatile_i32(&mut poly);
    }
    result.map(|()| poly)
}

/// Unpacks `bits`-bit little-endian coefficients and maps them by
/// `gamma1 - value`.
fn unpack_mask_poly(stream: &[u8], bits: u32, gamma1: i32, poly: &mut Poly) -> Result<()> {
    if bits == 0 || bits > 32 {
        return Err(Error::invalid_argument(DETAIL_PARAMETER));
    }
    let mask = u64::MAX.wrapping_shr(64_u32.wrapping_sub(bits));
    let mut accumulator = 0_u64;
    let mut available = 0_u32;
    let mut position = 0_usize;
    for coefficient in poly.iter_mut() {
        while available < bits {
            let byte = stream
                .get(position)
                .copied()
                .ok_or(Error::invalid_length(DETAIL_LENGTH))?;
            position = position.wrapping_add(1);
            accumulator |= u64::from(byte).wrapping_shl(available);
            available = available.wrapping_add(8);
        }
        let value = accumulator & mask;
        accumulator = accumulator.wrapping_shr(bits);
        available = available.wrapping_sub(bits);
        *coefficient = gamma1.wrapping_sub(low_i32(value));
    }
    Ok(())
}

/// Expands the masking vector `y` (`ExpandMask`).
///
/// # Errors
///
/// Rejects a non-ML-DSA `gamma1` or an output longer than `l`.
pub fn expand_mask(rho: &[u8; 64], kappa: u16, gamma1: i32, out: &mut [Poly]) -> Result<()> {
    let bits = if gamma1 == 1_i32.wrapping_shl(17) {
        18_u32
    } else if gamma1 == 1_i32.wrapping_shl(19) {
        20_u32
    } else {
        return Err(Error::invalid_argument(DETAIL_PARAMETER));
    };
    let stream_length = N
        .checked_mul(usize::try_from(bits).map_err(|_| Error::overflow(DETAIL_LENGTH))?)
        .ok_or(Error::overflow(DETAIL_LENGTH))?
        .wrapping_div(8);
    let mut stream = SecretBytes::<640>::zeroed();
    let prefix = stream
        .as_mut_secret_slice()
        .get_mut(..stream_length)
        .ok_or(Error::invalid_length(DETAIL_LENGTH))?;
    for (index, poly) in out.iter_mut().enumerate() {
        let nonce =
            kappa.wrapping_add(u16::try_from(index).map_err(|_| Error::overflow(DETAIL_LENGTH))?);
        let mut input = SecretBytes::<66>::zeroed();
        input
            .as_mut_secret_slice()
            .get_mut(..64)
            .ok_or(Error::internal(DETAIL_LENGTH))?
            .copy_from_slice(rho);
        write_nonce(input.as_mut_secret_slice(), 64, nonce)?;
        let mut hasher = Shake256::new()?;
        hasher.update(input.as_secret_slice())?;
        hasher.squeeze(prefix)?;
        unpack_mask_poly(prefix, bits, gamma1, poly)?;
    }
    Ok(())
}

/// Samples the challenge polynomial with `tau` coefficients in `{-1, 1}`.
///
/// # Errors
///
/// Rejects `tau` above the ring dimension and propagates hash failures.
pub fn sample_in_ball(rho: &[u8], tau: u32) -> Result<Poly> {
    let tau_usize = usize::try_from(tau).map_err(|_| Error::overflow(DETAIL_PARAMETER))?;
    if tau_usize > N {
        return Err(Error::invalid_argument(DETAIL_PARAMETER));
    }
    let mut hasher = Shake256::new()?;
    hasher.update(rho)?;
    let mut reader = hasher.finalize()?;
    let mut signs = [0_u8; 8];
    reader.squeeze(&mut signs)?;
    let mut poly = [0_i32; N];
    let mut k = 0_usize;
    for i in N.saturating_sub(tau_usize)..N {
        let j = loop {
            let mut byte = [0_u8; 1];
            reader.squeeze(&mut byte)?;
            let candidate = usize::from(byte.first().copied().unwrap_or(0));
            if candidate <= i {
                break candidate;
            }
        };
        let from_j = poly.get(j).copied().unwrap_or(0);
        if let Some(slot) = poly.get_mut(i) {
            *slot = from_j;
        }
        let sign_byte = signs.get(k.wrapping_div(8)).copied().unwrap_or(0);
        let shift =
            u32::try_from(k.wrapping_rem(8)).map_err(|_| Error::overflow(DETAIL_PARAMETER))?;
        let bit = sign_byte.wrapping_shr(shift) & 1;
        if let Some(slot) = poly.get_mut(j) {
            *slot = 1_i32.wrapping_sub(i32::from(bit).wrapping_mul(2));
        }
        k = k.wrapping_add(1);
    }
    Ok(poly)
}
