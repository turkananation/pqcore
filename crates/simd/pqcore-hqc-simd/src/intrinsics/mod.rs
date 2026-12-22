//! Architecture-specific HQC kernels.
//!
//! This module is the only place in the crate that contains `unsafe` code.
//! The PCLMULQDQ path is runtime-detected (CPUID, cached) and the portable
//! bit-serial schoolbook remains the fallback.
//!
//! x86_64: carry-less 64x64 multiplication for the Karatsuba base case.

#[cfg(target_arch = "x86_64")]
mod x86;

/// XORs the carry-less product of `left` and `right` into `result`.
///
/// Both operands are whole 64-bit words; `result` must have room for
/// `left.len() + right.len()` words. Returns `false` when no intrinsic path is
/// available, leaving `result` untouched.
pub(crate) fn schoolbook_xor(result: &mut [u64], left: &[u64], right: &[u64]) -> bool {
    if result.len() < left.len().wrapping_add(right.len()) {
        return false;
    }
    #[cfg(target_arch = "x86_64")]
    if x86::pclmul_supported() {
        // SAFETY: PCLMULQDQ is supported and `result` is large enough for the
        // full product.
        unsafe { x86::schoolbook_xor(result, left, right) };
        return true;
    }
    false
}
