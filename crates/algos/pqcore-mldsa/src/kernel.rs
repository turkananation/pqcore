//! Backend-neutral ML-DSA polynomial kernel contract.
//!
//! The portable scalar functions in [`crate::ntt`] and [`crate::reduce`] are
//! the reference implementation. Separate backend crates (for example
//! `pqcore-mldsa-simd`) implement [`MlDsaKernel`] and are differentially
//! tested for bit-identical output. The trait is allocation-free and has no
//! `unsafe` requirement.

use pqcore_types::Result;

use crate::ntt::{
    Poly, inv_ntt as portable_inv_ntt, ntt as portable_ntt, pointwise_mul as portable_pointwise_mul,
};
use crate::reduce::{caddq as portable_caddq, csubq as portable_csubq, reduce32};

/// Polynomial operations required by an ML-DSA backend.
///
/// Implementations must return exactly the same coefficient values as the
/// portable reference kernel for every input in the documented domain. This
/// is a bit-identical contract, not an approximation: differential tests
/// compare every coefficient of every operation. Methods return [`Result`] so
/// hardware or accelerated backends can report typed failures instead of
/// panicking; the portable backend is infallible.
pub trait MlDsaKernel {
    /// Applies the forward NTT in place.
    ///
    /// # Errors
    ///
    /// Returns a typed error if the backend cannot complete the transform.
    fn ntt(&self, poly: &mut Poly) -> Result<()>;

    /// Applies the inverse NTT and `256^-1 mod q` scaling in place.
    ///
    /// # Errors
    ///
    /// Returns a typed error if the backend cannot complete the transform.
    fn inv_ntt(&self, poly: &mut Poly) -> Result<()>;

    /// Writes the coefficient-wise product of `left` and `right` into
    /// `output`.
    ///
    /// # Errors
    ///
    /// Returns a typed error if the backend cannot complete the operation.
    fn pointwise_mul(&self, output: &mut Poly, left: &Poly, right: &Poly) -> Result<()>;

    /// Applies Barrett reduction to every coefficient.
    ///
    /// The result is a signed representative congruent to the input modulo
    /// `q`; it is not canonical. Use [`MlDsaKernel::caddq`] when a value in
    /// `[0, q)` is required.
    ///
    /// # Errors
    ///
    /// Returns a typed error if the backend cannot complete the reduction.
    fn reduce(&self, poly: &mut Poly) -> Result<()>;

    /// Maps every signed representative into `[0, q)`.
    ///
    /// # Errors
    ///
    /// Returns a typed error if the backend cannot complete the operation.
    fn caddq(&self, poly: &mut Poly) -> Result<()>;

    /// Subtracts `q` from every coefficient that is at least `q`.
    ///
    /// # Errors
    ///
    /// Returns a typed error if the backend cannot complete the operation.
    fn csubq(&self, poly: &mut Poly) -> Result<()>;
}

/// Portable scalar reference implementation of [`MlDsaKernel`].
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct PortableMlDsaKernel;

impl PortableMlDsaKernel {
    /// Creates the stateless portable kernel.
    pub const fn new() -> Self {
        Self
    }
}

impl MlDsaKernel for PortableMlDsaKernel {
    fn ntt(&self, poly: &mut Poly) -> Result<()> {
        portable_ntt(poly);
        Ok(())
    }

    fn inv_ntt(&self, poly: &mut Poly) -> Result<()> {
        portable_inv_ntt(poly);
        Ok(())
    }

    fn pointwise_mul(&self, output: &mut Poly, left: &Poly, right: &Poly) -> Result<()> {
        *output = portable_pointwise_mul(left, right);
        Ok(())
    }

    fn reduce(&self, poly: &mut Poly) -> Result<()> {
        for value in poly.iter_mut() {
            *value = reduce32(*value);
        }
        Ok(())
    }

    fn caddq(&self, poly: &mut Poly) -> Result<()> {
        for value in poly.iter_mut() {
            *value = portable_caddq(*value);
        }
        Ok(())
    }

    fn csubq(&self, poly: &mut Poly) -> Result<()> {
        for value in poly.iter_mut() {
            *value = portable_csubq(*value);
        }
        Ok(())
    }
}
