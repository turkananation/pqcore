//! Bounded modular arithmetic: residues, Barrett reduction, Montgomery form.

use pqcore_ct::lt_mask_u64;
use pqcore_types::error::{Error, Result};

const DETAIL_MODULUS: u32 = 0x0101;
const DETAIL_RESIDUE: u32 = 0x0102;
const DETAIL_REDUCTION: u32 = 0x0103;

fn validate_modulus(modulus: u32) -> Result<()> {
    if modulus < 2 {
        return Err(Error::invalid_argument(DETAIL_MODULUS));
    }
    Ok(())
}

fn validate_residue(value: u32, modulus: u32) -> Result<()> {
    validate_modulus(modulus)?;
    if value >= modulus {
        return Err(Error::out_of_range(DETAIL_RESIDUE));
    }
    Ok(())
}

/// Adds two residues modulo `modulus`.
///
/// # Errors
///
/// Rejects a modulus below two or operands that are not reduced.
pub fn add_mod(left: u32, right: u32, modulus: u32) -> Result<u32> {
    validate_residue(left, modulus)?;
    validate_residue(right, modulus)?;
    let sum = u64::from(left).wrapping_add(u64::from(right));
    let modulus64 = u64::from(modulus);
    let reduced = if sum >= modulus64 {
        sum.wrapping_sub(modulus64)
    } else {
        sum
    };
    u32::try_from(reduced).map_err(|_| Error::internal(DETAIL_REDUCTION))
}

/// Subtracts two residues modulo `modulus`.
///
/// # Errors
///
/// Rejects a modulus below two or operands that are not reduced.
pub fn sub_mod(left: u32, right: u32, modulus: u32) -> Result<u32> {
    validate_residue(left, modulus)?;
    validate_residue(right, modulus)?;
    if left >= right {
        Ok(left.wrapping_sub(right))
    } else {
        let modulus64 = u64::from(modulus);
        let result = u64::from(left)
            .wrapping_add(modulus64)
            .wrapping_sub(u64::from(right));
        u32::try_from(result).map_err(|_| Error::internal(DETAIL_REDUCTION))
    }
}

/// Multiplies two residues modulo `modulus`.
///
/// # Errors
///
/// Rejects a modulus below two or operands that are not reduced.
pub fn mul_mod(left: u32, right: u32, modulus: u32) -> Result<u32> {
    validate_residue(left, modulus)?;
    validate_residue(right, modulus)?;
    let product = u64::from(left).wrapping_mul(u64::from(right));
    let reduced = product
        .checked_rem(u64::from(modulus))
        .ok_or(Error::internal(DETAIL_REDUCTION))?;
    u32::try_from(reduced).map_err(|_| Error::internal(DETAIL_REDUCTION))
}

/// Computes `base^exponent mod modulus` by square-and-multiply.
///
/// This is variable-time in the exponent and must only be used with public
/// parameters such as NTT roots.
///
/// # Errors
///
/// Rejects a modulus below two or a base that is not reduced.
pub fn pow_mod(base: u32, exponent: u32, modulus: u32) -> Result<u32> {
    validate_residue(base, modulus)?;
    let mut result = 1_u32;
    let mut square = base;
    let mut remaining = exponent;
    let mut rounds = 0_u32;
    while remaining != 0 && rounds < u32::BITS {
        if remaining & 1 != 0 {
            result = mul_mod(result, square, modulus)?;
        }
        square = mul_mod(square, square, modulus)?;
        remaining >>= 1;
        rounds = rounds.wrapping_add(1);
    }
    Ok(result)
}

/// Barrett reducer for one fixed modulus.
#[derive(Clone, Copy, Debug)]
pub struct Barrett {
    modulus: u32,
    reciprocal: u64,
}

impl Barrett {
    /// Creates a reducer.
    ///
    /// # Errors
    ///
    /// Rejects a modulus below two.
    pub fn new(modulus: u32) -> Result<Self> {
        validate_modulus(modulus)?;
        let numerator = 1_u128.wrapping_shl(64);
        let reciprocal = numerator
            .checked_div(u128::from(modulus))
            .ok_or(Error::internal(DETAIL_REDUCTION))?;
        let reciprocal =
            u64::try_from(reciprocal).map_err(|_| Error::internal(DETAIL_REDUCTION))?;
        Ok(Self {
            modulus,
            reciprocal,
        })
    }

    /// Returns the modulus.
    pub const fn modulus(&self) -> u32 {
        self.modulus
    }

    /// Reduces `value` modulo the configured modulus.
    ///
    /// `value` must be below `modulus^2`, which holds for a product of two
    /// residues.
    ///
    /// # Errors
    ///
    /// Rejects a value outside the documented bound.
    pub fn reduce(&self, value: u64) -> Result<u32> {
        let modulus64 = u64::from(self.modulus);
        let bound = modulus64.wrapping_mul(modulus64);
        if value >= bound {
            return Err(Error::out_of_range(DETAIL_REDUCTION));
        }
        let quotient = u128::from(value)
            .wrapping_mul(u128::from(self.reciprocal))
            .wrapping_shr(64);
        let quotient = u64::try_from(quotient).map_err(|_| Error::internal(DETAIL_REDUCTION))?;
        let mut remainder = value.wrapping_sub(quotient.wrapping_mul(modulus64));
        for _ in 0..2 {
            let greater_or_equal = !lt_mask_u64(remainder, modulus64);
            remainder = remainder.wrapping_sub(greater_or_equal & modulus64);
        }
        u32::try_from(remainder).map_err(|_| Error::internal(DETAIL_REDUCTION))
    }
}

/// Montgomery multiplier for one odd modulus.
#[derive(Clone, Copy, Debug)]
pub struct Montgomery {
    modulus: u32,
    neg_inverse: u32,
    r2: u32,
}

impl Montgomery {
    /// Creates a multiplier.
    ///
    /// # Errors
    ///
    /// Rejects an even modulus or one below three.
    pub fn new(modulus: u32) -> Result<Self> {
        if modulus < 3 || modulus.is_multiple_of(2) {
            return Err(Error::invalid_argument(DETAIL_MODULUS));
        }
        let mut inverse = 1_u32;
        for _ in 0..5 {
            inverse = inverse.wrapping_mul(2_u32.wrapping_sub(modulus.wrapping_mul(inverse)));
        }
        let neg_inverse = 0_u32.wrapping_sub(inverse);
        let r = 1_u128
            .wrapping_shl(32)
            .checked_rem(u128::from(modulus))
            .ok_or(Error::internal(DETAIL_REDUCTION))?;
        let r = u64::try_from(r).map_err(|_| Error::internal(DETAIL_REDUCTION))?;
        let r2 = r
            .wrapping_mul(r)
            .checked_rem(u64::from(modulus))
            .ok_or(Error::internal(DETAIL_REDUCTION))?;
        let r2 = u32::try_from(r2).map_err(|_| Error::internal(DETAIL_REDUCTION))?;
        Ok(Self {
            modulus,
            neg_inverse,
            r2,
        })
    }

    /// Returns the modulus.
    pub const fn modulus(&self) -> u32 {
        self.modulus
    }

    /// Reduces a double-width value by one Montgomery step.
    ///
    /// # Errors
    ///
    /// Rejects a value at or above `modulus * 2^32`.
    pub fn reduce(&self, value: u64) -> Result<u32> {
        let modulus64 = u64::from(self.modulus);
        let bound = modulus64.wrapping_shl(32);
        if value >= bound {
            return Err(Error::out_of_range(DETAIL_REDUCTION));
        }
        let low =
            u32::try_from(value & 0xFFFF_FFFF).map_err(|_| Error::internal(DETAIL_REDUCTION))?;
        let quotient = low.wrapping_mul(self.neg_inverse);
        let sum = value.wrapping_add(u64::from(quotient).wrapping_mul(modulus64));
        let shifted = sum.wrapping_shr(32);
        let reduced = u32::try_from(shifted).map_err(|_| Error::internal(DETAIL_REDUCTION))?;
        if reduced >= self.modulus {
            Ok(reduced.wrapping_sub(self.modulus))
        } else {
            Ok(reduced)
        }
    }

    /// Multiplies two residues in Montgomery form.
    ///
    /// # Errors
    ///
    /// Rejects operands that are not reduced.
    pub fn mul(&self, left: u32, right: u32) -> Result<u32> {
        validate_residue(left, self.modulus)?;
        validate_residue(right, self.modulus)?;
        self.reduce(u64::from(left).wrapping_mul(u64::from(right)))
    }

    /// Converts a residue into Montgomery form.
    ///
    /// # Errors
    ///
    /// Rejects a value that is not reduced.
    pub fn to_montgomery(self, value: u32) -> Result<u32> {
        self.mul(value, self.r2)
    }

    /// Converts a Montgomery residue back to ordinary form.
    ///
    /// # Errors
    ///
    /// Rejects a value that is not reduced.
    pub fn to_standard(self, value: u32) -> Result<u32> {
        validate_residue(value, self.modulus)?;
        self.reduce(u64::from(value))
    }
}
