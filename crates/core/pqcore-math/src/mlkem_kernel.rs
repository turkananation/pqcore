//! Backend-neutral ML-KEM polynomial kernel contract.
//!
//! The portable scalar functions in [`crate::mlkem`] are the reference
//! implementation. Separate backend crates (for example
//! `pqcore-mlkem-simd`) implement [`MlKemKernel`] and are differentially
//! tested for bit-identical output. The trait is allocation-free and has no
//! `unsafe` requirement.

use pqcore_types::error::Result;

use crate::mlkem::{
    Poly, base_mul_add as portable_base_mul_add, field_add, field_sub, inv_ntt as portable_inv_ntt,
    ntt as portable_ntt, reduce_poly, sample_cbd as portable_sample_cbd,
};

/// Polynomial operations required by an ML-KEM backend.
///
/// Implementations must return exactly the same coefficient values as the
/// portable reference kernel for every input in the documented domain.
/// Methods return [`Result`] so hardware or accelerated backends can report
/// typed failures instead of panicking; the portable backend is infallible
/// after its callers satisfy the documented coefficient bounds.
pub trait MlKemKernel {
    /// Applies the forward NTT in place.
    ///
    /// # Errors
    ///
    /// Returns a typed error if the backend cannot complete the transform.
    fn ntt(&self, poly: &mut Poly) -> Result<()>;

    /// Applies the inverse NTT and `128^-1 mod q` scaling in place.
    ///
    /// # Errors
    ///
    /// Returns a typed error if the backend cannot complete the transform.
    fn inv_ntt(&self, poly: &mut Poly) -> Result<()>;

    /// Adds `left * right` in the NTT domain into `accumulator`.
    ///
    /// # Errors
    ///
    /// Returns a typed error if the backend cannot complete the operation.
    fn base_mul_add(&self, accumulator: &mut Poly, left: &Poly, right: &Poly) -> Result<()>;

    /// Reduces every coefficient into `[0, q)`.
    ///
    /// # Errors
    ///
    /// Returns a typed error if the backend cannot complete the reduction.
    fn reduce(&self, poly: &mut Poly) -> Result<()>;

    /// Adds `addend` coefficient-wise with modular reduction.
    ///
    /// # Errors
    ///
    /// Returns a typed error if the backend cannot complete the operation.
    fn add_assign(&self, poly: &mut Poly, addend: &Poly) -> Result<()>;

    /// Subtracts `subtrahend` coefficient-wise with modular reduction.
    ///
    /// # Errors
    ///
    /// Returns a typed error if the backend cannot complete the operation.
    fn sub_assign(&self, poly: &mut Poly, subtrahend: &Poly) -> Result<()>;

    /// Samples a polynomial from centered binomial bytes.
    ///
    /// # Errors
    ///
    /// Propagates input-length or parameter validation errors.
    fn sample_cbd(&self, bytes: &[u8], eta: u32, poly: &mut Poly) -> Result<()>;
}

/// Portable scalar reference implementation of [`MlKemKernel`].
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct PortableMlKemKernel;

impl PortableMlKemKernel {
    /// Creates the stateless portable kernel.
    pub const fn new() -> Self {
        Self
    }
}

impl MlKemKernel for PortableMlKemKernel {
    fn ntt(&self, poly: &mut Poly) -> Result<()> {
        portable_ntt(poly);
        Ok(())
    }

    fn inv_ntt(&self, poly: &mut Poly) -> Result<()> {
        portable_inv_ntt(poly);
        Ok(())
    }

    fn base_mul_add(&self, accumulator: &mut Poly, left: &Poly, right: &Poly) -> Result<()> {
        portable_base_mul_add(accumulator, left, right);
        Ok(())
    }

    fn reduce(&self, poly: &mut Poly) -> Result<()> {
        reduce_poly(poly);
        Ok(())
    }

    fn add_assign(&self, poly: &mut Poly, addend: &Poly) -> Result<()> {
        for (coefficient, other) in poly.iter_mut().zip(addend.iter()) {
            *coefficient = field_add(*coefficient, *other);
        }
        Ok(())
    }

    fn sub_assign(&self, poly: &mut Poly, subtrahend: &Poly) -> Result<()> {
        for (coefficient, other) in poly.iter_mut().zip(subtrahend.iter()) {
            *coefficient = field_sub(*coefficient, *other);
        }
        Ok(())
    }

    fn sample_cbd(&self, bytes: &[u8], eta: u32, poly: &mut Poly) -> Result<()> {
        portable_sample_cbd(bytes, eta, poly)
    }
}
