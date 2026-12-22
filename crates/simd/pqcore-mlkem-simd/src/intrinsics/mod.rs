//! Architecture-specific ML-KEM polynomial kernels.
//!
//! This module is the only place in the crate that contains `unsafe` code.
//! Intrinsic routines have documented `SAFETY` contracts and the dispatch
//! functions below only call them after checking CPU support (once, at the
//! start of a transform) and buffer shape. The scalar lane code in the parent
//! module remains the fallback.
//!
//! - x86_64: AVX2 kernels, runtime-detected with CPUID/XGETBV.
//! - aarch64: NEON kernels; NEON is mandatory on aarch64.

#[cfg(target_arch = "aarch64")]
mod aarch64;
#[cfg(target_arch = "x86_64")]
mod x86;

/// Number of coefficients processed by one intrinsic vector.
pub(crate) const fn vector_width() -> usize {
    #[cfg(target_arch = "x86_64")]
    {
        16
    }
    #[cfg(target_arch = "aarch64")]
    {
        8
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        1
    }
}

/// Returns whether an intrinsic kernel is usable on this CPU.
pub(crate) fn accelerated_available() -> bool {
    #[cfg(target_arch = "x86_64")]
    {
        x86::avx2_supported()
    }
    #[cfg(target_arch = "aarch64")]
    {
        true
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        false
    }
}

/// Runs one forward NTT layer through the intrinsic kernel.
///
/// `accelerated` is [`accelerated_available`] computed once for the whole
/// transform, and `length` must be a multiple of [`vector_width`]. Returns
/// `false` (without consuming any zetas) when not accelerated.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
pub(crate) fn forward_layer(
    poly: &mut [u16; 256],
    length: usize,
    zetas: &mut impl Iterator<Item = u16>,
    accelerated: bool,
) -> bool {
    if !accelerated {
        return false;
    }
    let step = length.wrapping_mul(2);
    for block in poly.chunks_mut(step) {
        let zeta = zetas.next().unwrap_or(0);
        let (even, odd) = block.split_at_mut(length);
        #[cfg(target_arch = "x86_64")]
        // SAFETY: AVX2 was checked once by the caller and `length` is a
        // multiple of 16, so both slices are equal-length multiples of 16.
        unsafe {
            x86::butterfly_forward(even, odd, zeta)
        };
        #[cfg(target_arch = "aarch64")]
        // SAFETY: NEON is mandatory on aarch64 and `length` is a multiple of
        // 8, so both slices are equal-length multiples of 8.
        unsafe {
            aarch64::butterfly_forward(even, odd, zeta)
        };
    }
    true
}

/// Runs one inverse NTT layer through the intrinsic kernel.
///
/// `accelerated` is [`accelerated_available`] computed once for the whole
/// transform, and `length` must be a multiple of [`vector_width`]. Returns
/// `false` (without consuming any zetas) when not accelerated.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
pub(crate) fn inverse_layer(
    poly: &mut [u16; 256],
    length: usize,
    zetas: &mut impl Iterator<Item = u16>,
    accelerated: bool,
) -> bool {
    if !accelerated {
        return false;
    }
    let step = length.wrapping_mul(2);
    for block in poly.chunks_mut(step) {
        let zeta = zetas.next().unwrap_or(0);
        let (even, odd) = block.split_at_mut(length);
        #[cfg(target_arch = "x86_64")]
        // SAFETY: AVX2 was checked once by the caller and `length` is a
        // multiple of 16, so both slices are equal-length multiples of 16.
        unsafe {
            x86::butterfly_inverse(even, odd, zeta)
        };
        #[cfg(target_arch = "aarch64")]
        // SAFETY: NEON is mandatory on aarch64 and `length` is a multiple of
        // 8, so both slices are equal-length multiples of 8.
        unsafe {
            aarch64::butterfly_inverse(even, odd, zeta)
        };
    }
    true
}

/// Reduces every coefficient with the intrinsic kernel when available.
pub(crate) fn reduce(poly: &mut [u16]) -> bool {
    if !vector_poly(poly) || !accelerated_available() {
        return false;
    }
    #[cfg(target_arch = "x86_64")]
    // SAFETY: AVX2 is supported and `poly` is a multiple of 16 u16 values.
    unsafe {
        x86::reduce(poly)
    };
    #[cfg(target_arch = "aarch64")]
    // SAFETY: NEON is mandatory on aarch64 and `poly` is a multiple of 8.
    unsafe {
        aarch64::reduce(poly)
    };
    true
}

/// Adds two polynomials with the intrinsic kernel when available.
pub(crate) fn add_assign(poly: &mut [u16], addend: &[u16]) -> bool {
    if !vector_poly(poly) || addend.len() != poly.len() || !accelerated_available() {
        return false;
    }
    #[cfg(target_arch = "x86_64")]
    // SAFETY: AVX2 is supported and both slices are multiples of 16.
    unsafe {
        x86::add_assign(poly, addend)
    };
    #[cfg(target_arch = "aarch64")]
    // SAFETY: NEON is mandatory on aarch64 and both slices are multiples of 8.
    unsafe {
        aarch64::add_assign(poly, addend)
    };
    true
}

/// Subtracts two polynomials with the intrinsic kernel when available.
pub(crate) fn sub_assign(poly: &mut [u16], subtrahend: &[u16]) -> bool {
    if !vector_poly(poly) || subtrahend.len() != poly.len() || !accelerated_available() {
        return false;
    }
    #[cfg(target_arch = "x86_64")]
    // SAFETY: AVX2 is supported and both slices are multiples of 16.
    unsafe {
        x86::sub_assign(poly, subtrahend)
    };
    #[cfg(target_arch = "aarch64")]
    // SAFETY: NEON is mandatory on aarch64 and both slices are multiples of 8.
    unsafe {
        aarch64::sub_assign(poly, subtrahend)
    };
    true
}

/// Scales every coefficient by `factor` with the intrinsic kernel.
pub(crate) fn scale(poly: &mut [u16], factor: u16) -> bool {
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    let _ = factor;
    if !vector_poly(poly) || !accelerated_available() {
        return false;
    }
    #[cfg(target_arch = "x86_64")]
    // SAFETY: AVX2 is supported and `poly` is a multiple of 16.
    unsafe {
        x86::scale(poly, factor)
    };
    #[cfg(target_arch = "aarch64")]
    // SAFETY: NEON is mandatory on aarch64 and `poly` is a multiple of 8.
    unsafe {
        aarch64::scale(poly, factor)
    };
    true
}

/// Adds `left * right` into `accumulator` with the intrinsic kernel.
pub(crate) fn base_mul_add(accumulator: &mut [u16], left: &[u16], right: &[u16]) -> bool {
    if !vector_poly(accumulator)
        || left.len() != accumulator.len()
        || right.len() != accumulator.len()
        || !accelerated_available()
    {
        return false;
    }
    #[cfg(target_arch = "x86_64")]
    // SAFETY: AVX2 is supported and all three slices are multiples of 16.
    unsafe {
        x86::base_mul_add(accumulator, left, right)
    };
    #[cfg(target_arch = "aarch64")]
    // SAFETY: NEON is mandatory and all three slices are multiples of 8.
    unsafe {
        aarch64::base_mul_add(accumulator, left, right)
    };
    true
}

/// A slice holds a whole number of vector-width coefficients.
fn vector_poly(poly: &[u16]) -> bool {
    let width = vector_width();
    poly.len() >= width && poly.len().is_multiple_of(width)
}
