//! Polynomial operations over a prime field.

use pqcore_types::error::{Error, Result};

use crate::modular::{add_mod, mul_mod, sub_mod};

const DETAIL_LENGTH: u32 = 0x0301;
const DETAIL_MODULUS: u32 = 0x0302;

fn validate(left: &[u32], right: &[u32], modulus: u32) -> Result<()> {
    if left.len() != right.len() {
        return Err(Error::invalid_length(DETAIL_LENGTH));
    }
    if modulus < 2 {
        return Err(Error::invalid_argument(DETAIL_MODULUS));
    }
    for value in left.iter().chain(right.iter()) {
        if *value >= modulus {
            return Err(Error::out_of_range(DETAIL_MODULUS));
        }
    }
    Ok(())
}

/// Coefficient-wise addition.
///
/// # Errors
///
/// Rejects length mismatch, a modulus below two, and unreduced coefficients.
pub fn add_assign(left: &mut [u32], right: &[u32], modulus: u32) -> Result<()> {
    validate(left, right, modulus)?;
    for (target, value) in left.iter_mut().zip(right.iter()) {
        *target = add_mod(*target, *value, modulus)?;
    }
    Ok(())
}

/// Coefficient-wise subtraction.
///
/// # Errors
///
/// Rejects length mismatch, a modulus below two, and unreduced coefficients.
pub fn sub_assign(left: &mut [u32], right: &[u32], modulus: u32) -> Result<()> {
    validate(left, right, modulus)?;
    for (target, value) in left.iter_mut().zip(right.iter()) {
        *target = sub_mod(*target, *value, modulus)?;
    }
    Ok(())
}

/// Coefficient-wise multiplication.
///
/// # Errors
///
/// Rejects length mismatch, a modulus below two, and unreduced coefficients.
pub fn pointwise_mul(left: &mut [u32], right: &[u32], modulus: u32) -> Result<()> {
    validate(left, right, modulus)?;
    for (target, value) in left.iter_mut().zip(right.iter()) {
        *target = mul_mod(*target, *value, modulus)?;
    }
    Ok(())
}

/// Negates every coefficient.
///
/// # Errors
///
/// Rejects a modulus below two and unreduced coefficients.
pub fn negate(values: &mut [u32], modulus: u32) -> Result<()> {
    if modulus < 2 {
        return Err(Error::invalid_argument(DETAIL_MODULUS));
    }
    for value in values.iter_mut() {
        if *value >= modulus {
            return Err(Error::out_of_range(DETAIL_MODULUS));
        }
        *value = if *value == 0 {
            0
        } else {
            modulus.wrapping_sub(*value)
        };
    }
    Ok(())
}
