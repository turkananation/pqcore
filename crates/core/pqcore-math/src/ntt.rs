//! Generic in-place number-theoretic transform over a prime field.
//!
//! The forward transform is bit-reversal followed by decimation-in-time
//! butterflies; the inverse is decimation-in-frequency butterflies followed by
//! bit reversal and scaling by `N^-1`. Both are bounded by the compile-time
//! transform length.

use pqcore_types::error::{Error, Result};

use crate::modular::{add_mod, mul_mod, pow_mod, sub_mod};

const DETAIL_LENGTH: u32 = 0x0201;
const DETAIL_MODULUS: u32 = 0x0202;
const DETAIL_DOMAIN: u32 = 0x0203;
const DETAIL_INDEX: u32 = 0x0204;

/// Ring parameters for a power-of-two NTT.
pub trait NttParams {
    /// Transform length; must be a power of two.
    const N: usize;
    /// Prime modulus.
    const MODULUS: u32;
    /// Primitive `N`-th root of unity, not a full generator.
    const ROOT: u32;
}

fn read(values: &[u32], index: usize) -> Result<u32> {
    values
        .get(index)
        .copied()
        .ok_or(Error::out_of_range(DETAIL_INDEX))
}

fn write(values: &mut [u32], index: usize, value: u32) -> Result<()> {
    match values.get_mut(index) {
        Some(slot) => {
            *slot = value;
            Ok(())
        }
        None => Err(Error::out_of_range(DETAIL_INDEX)),
    }
}

fn validate<P: NttParams>(values: &[u32]) -> Result<()> {
    if values.len() != P::N || P::N == 0 || !P::N.is_power_of_two() {
        return Err(Error::invalid_length(DETAIL_LENGTH));
    }
    if P::MODULUS < 2 {
        return Err(Error::invalid_argument(DETAIL_MODULUS));
    }
    for value in values {
        if *value >= P::MODULUS {
            return Err(Error::out_of_range(DETAIL_MODULUS));
        }
    }
    Ok(())
}

/// Applies the forward NTT in place.
///
/// # Errors
///
/// Rejects a length other than `P::N`, a non-power-of-two length, a modulus
/// below two, and values that are not reduced.
pub fn ntt<P: NttParams>(values: &mut [u32]) -> Result<()> {
    validate::<P>(values)?;
    let length_limit = P::N;
    let bits = length_limit.trailing_zeros();
    let shift = usize::BITS.wrapping_sub(bits);
    for index in 0..length_limit {
        let reversed = index.reverse_bits().wrapping_shr(shift);
        if index < reversed {
            let forward = read(values, index)?;
            let backward = read(values, reversed)?;
            write(values, index, backward)?;
            write(values, reversed, forward)?;
        }
    }

    let modulus = P::MODULUS;
    let n_u32 = u32::try_from(length_limit).map_err(|_| Error::overflow(DETAIL_LENGTH))?;
    if pow_mod(P::ROOT, n_u32, modulus)? != 1 {
        return Err(Error::invalid_argument(DETAIL_DOMAIN));
    }
    let mut length = 2_usize;
    while length <= length_limit {
        let length_u32 = u32::try_from(length).map_err(|_| Error::overflow(DETAIL_LENGTH))?;
        if !modulus.wrapping_sub(1).is_multiple_of(length_u32) {
            return Err(Error::invalid_argument(DETAIL_DOMAIN));
        }
        let exponent = n_u32
            .checked_div(length_u32)
            .ok_or(Error::invalid_argument(DETAIL_LENGTH))?;
        let root = pow_mod(P::ROOT, exponent, modulus)?;
        let half = length.wrapping_div(2);
        let mut start = 0_usize;
        while start < length_limit {
            let mut twiddle = 1_u32;
            for offset in 0..half {
                let even_index = start.wrapping_add(offset);
                let odd_index = even_index.wrapping_add(half);
                let even = read(values, even_index)?;
                let odd = mul_mod(twiddle, read(values, odd_index)?, modulus)?;
                write(values, even_index, add_mod(even, odd, modulus)?)?;
                write(values, odd_index, sub_mod(even, odd, modulus)?)?;
                twiddle = mul_mod(twiddle, root, modulus)?;
            }
            start = start.wrapping_add(length);
        }
        length = length
            .checked_mul(2)
            .ok_or(Error::overflow(DETAIL_LENGTH))?;
    }
    Ok(())
}

/// Applies the inverse NTT in place.
///
/// # Errors
///
/// Rejects a length other than `P::N`, a non-power-of-two length, a modulus
/// below two, and values that are not reduced.
pub fn intt<P: NttParams>(values: &mut [u32]) -> Result<()> {
    validate::<P>(values)?;
    let length_limit = P::N;
    let modulus = P::MODULUS;
    let n_u32 = u32::try_from(length_limit).map_err(|_| Error::overflow(DETAIL_LENGTH))?;
    if pow_mod(P::ROOT, n_u32, modulus)? != 1 {
        return Err(Error::invalid_argument(DETAIL_DOMAIN));
    }
    let mut length = length_limit;
    while length >= 2 {
        let length_u32 = u32::try_from(length).map_err(|_| Error::overflow(DETAIL_LENGTH))?;
        if !modulus.wrapping_sub(1).is_multiple_of(length_u32) {
            return Err(Error::invalid_argument(DETAIL_DOMAIN));
        }
        let exponent = n_u32
            .checked_div(length_u32)
            .ok_or(Error::invalid_argument(DETAIL_LENGTH))?;
        let root = pow_mod(P::ROOT, exponent, modulus)?;
        let inverse_root = pow_mod(root, modulus.wrapping_sub(2), modulus)?;
        let half = length.wrapping_div(2);
        let mut start = 0_usize;
        while start < length_limit {
            let mut twiddle = 1_u32;
            for offset in 0..half {
                let first_index = start.wrapping_add(offset);
                let second_index = first_index.wrapping_add(half);
                let first = read(values, first_index)?;
                let second = read(values, second_index)?;
                write(values, first_index, add_mod(first, second, modulus)?)?;
                let difference = sub_mod(first, second, modulus)?;
                write(values, second_index, mul_mod(difference, twiddle, modulus)?)?;
                twiddle = mul_mod(twiddle, inverse_root, modulus)?;
            }
            start = start.wrapping_add(length);
        }
        length = length.wrapping_div(2);
    }

    let bits = length_limit.trailing_zeros();
    let shift = usize::BITS.wrapping_sub(bits);
    for index in 0..length_limit {
        let reversed = index.reverse_bits().wrapping_shr(shift);
        if index < reversed {
            let forward = read(values, index)?;
            let backward = read(values, reversed)?;
            write(values, index, backward)?;
            write(values, reversed, forward)?;
        }
    }

    let n = u32::try_from(length_limit).map_err(|_| Error::overflow(DETAIL_LENGTH))?;
    let n_inverse = pow_mod(n, modulus.wrapping_sub(2), modulus)?;
    for value in values.iter_mut() {
        *value = mul_mod(*value, n_inverse, modulus)?;
    }
    Ok(())
}

/// Kernel interface implemented by software and hardware NTT backends.
pub trait NttKernel {
    /// Forward transform over a validated slice.
    ///
    /// # Errors
    ///
    /// Returns a typed error for invalid lengths or values.
    fn forward(&mut self, values: &mut [u32]) -> Result<()>;

    /// Inverse transform over a validated slice.
    ///
    /// # Errors
    ///
    /// Returns a typed error for invalid lengths or values.
    fn inverse(&mut self, values: &mut [u32]) -> Result<()>;
}
