//! Architecture-specific ML-DSA polynomial kernels.
//!
//! This module is the only place in the crate that contains `unsafe` code.
//! Intrinsic routines have documented `SAFETY` contracts and the dispatch
//! functions below only call them after checking CPU support and buffer
//! shape. The scalar lane code in the parent module remains the fallback.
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
        8
    }
    #[cfg(target_arch = "aarch64")]
    {
        4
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

/// Runs the forward butterfly block on the intrinsic kernel when available.
///
/// Returns `false` when no kernel exists or the slices are not a whole number
/// of vectors, leaving the inputs untouched.
pub(crate) fn butterfly_forward(even: &mut [i32], odd: &mut [i32], twiddle: i32) -> bool {
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    let _ = twiddle;
    if !accelerated_available() || !vector_block(even, odd) {
        return false;
    }
    #[cfg(target_arch = "x86_64")]
    // SAFETY: AVX2 is supported and the slices hold the same non-zero
    // multiple of 8 initialized i32 coefficients.
    unsafe {
        x86::butterfly_forward(even, odd, twiddle)
    };
    #[cfg(target_arch = "aarch64")]
    // SAFETY: NEON is mandatory on aarch64 and the slices hold the same
    // non-zero multiple of 4 initialized i32 coefficients.
    unsafe {
        aarch64::butterfly_forward(even, odd, twiddle)
    };
    true
}

/// Runs the inverse butterfly block on the intrinsic kernel when available.
pub(crate) fn butterfly_inverse(even: &mut [i32], odd: &mut [i32], twiddle: i32) -> bool {
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    let _ = twiddle;
    if !accelerated_available() || !vector_block(even, odd) {
        return false;
    }
    #[cfg(target_arch = "x86_64")]
    // SAFETY: AVX2 is supported and the slices hold the same non-zero
    // multiple of 8 initialized i32 coefficients.
    unsafe {
        x86::butterfly_inverse(even, odd, twiddle)
    };
    #[cfg(target_arch = "aarch64")]
    // SAFETY: NEON is mandatory on aarch64 and the slices hold the same
    // non-zero multiple of 4 initialized i32 coefficients.
    unsafe {
        aarch64::butterfly_inverse(even, odd, twiddle)
    };
    true
}

/// Multiplies two polynomials pointwise with the intrinsic kernel.
pub(crate) fn pointwise_mul(output: &mut [i32], left: &[i32], right: &[i32]) -> bool {
    if !vector_poly(output)
        || left.len() != output.len()
        || right.len() != output.len()
        || !accelerated_available()
    {
        return false;
    }
    #[cfg(target_arch = "x86_64")]
    // SAFETY: AVX2 is supported and all three slices are multiples of 8.
    unsafe {
        x86::pointwise_mul(output, left, right)
    };
    #[cfg(target_arch = "aarch64")]
    // SAFETY: NEON is mandatory on aarch64 and all three slices are multiples of 4.
    unsafe {
        aarch64::pointwise_mul(output, left, right)
    };
    true
}

/// Applies Barrett reduction with the intrinsic kernel.
pub(crate) fn reduce(poly: &mut [i32]) -> bool {
    if !vector_poly(poly) || !accelerated_available() {
        return false;
    }
    #[cfg(target_arch = "x86_64")]
    // SAFETY: AVX2 is supported and `poly` is a multiple of 8 i32 values.
    unsafe {
        x86::reduce(poly)
    };
    #[cfg(target_arch = "aarch64")]
    // SAFETY: NEON is mandatory on aarch64 and `poly` is a multiple of 4.
    unsafe {
        aarch64::reduce(poly)
    };
    true
}

/// Applies `caddq` with the intrinsic kernel.
pub(crate) fn caddq(poly: &mut [i32]) -> bool {
    if !vector_poly(poly) || !accelerated_available() {
        return false;
    }
    #[cfg(target_arch = "x86_64")]
    // SAFETY: AVX2 is supported and `poly` is a multiple of 8 i32 values.
    unsafe {
        x86::caddq_poly(poly)
    };
    #[cfg(target_arch = "aarch64")]
    // SAFETY: NEON is mandatory on aarch64 and `poly` is a multiple of 4.
    unsafe {
        aarch64::caddq_poly(poly)
    };
    true
}

/// Applies `csubq` with the intrinsic kernel.
pub(crate) fn csubq(poly: &mut [i32]) -> bool {
    if !vector_poly(poly) || !accelerated_available() {
        return false;
    }
    #[cfg(target_arch = "x86_64")]
    // SAFETY: AVX2 is supported and `poly` is a multiple of 8 i32 values.
    unsafe {
        x86::csubq_poly(poly)
    };
    #[cfg(target_arch = "aarch64")]
    // SAFETY: NEON is mandatory on aarch64 and `poly` is a multiple of 4.
    unsafe {
        aarch64::csubq_poly(poly)
    };
    true
}

/// Scales every coefficient by `factor` with the intrinsic kernel.
pub(crate) fn scale(poly: &mut [i32], factor: i32) -> bool {
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    let _ = factor;
    if !vector_poly(poly) || !accelerated_available() {
        return false;
    }
    #[cfg(target_arch = "x86_64")]
    // SAFETY: AVX2 is supported and `poly` is a multiple of 8 i32 values.
    unsafe {
        x86::scale(poly, factor)
    };
    #[cfg(target_arch = "aarch64")]
    // SAFETY: NEON is mandatory on aarch64 and `poly` is a multiple of 4.
    unsafe {
        aarch64::scale(poly, factor)
    };
    true
}

/// Both slices are equal-length, non-empty multiples of the vector width.
fn vector_block(even: &[i32], odd: &[i32]) -> bool {
    let width = vector_width();
    even.len() == odd.len() && even.len() >= width && even.len().is_multiple_of(width)
}

/// A slice holds a whole number of vector-width coefficients.
fn vector_poly(poly: &[i32]) -> bool {
    let width = vector_width();
    poly.len() >= width && poly.len().is_multiple_of(width)
}
