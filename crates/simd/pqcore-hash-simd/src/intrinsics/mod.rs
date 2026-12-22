//! Architecture-specific four-way SHA-2 compression kernels.
//!
//! This module is the only place in the crate that contains `unsafe` code.
//! Each intrinsic routine is a small `unsafe fn` with a documented `SAFETY`
//! contract; the safe dispatch functions below check the CPU before calling
//! them.
//!
//! - x86_64: AVX2 four-way kernels, runtime-detected with CPUID/XGETBV.
//! - aarch64: NEON kernels (NEON is mandatory on aarch64).
//!
//! All other targets report the kernels as unavailable and the driver falls
//! back to the portable per-lane hashers.

#[cfg(target_arch = "aarch64")]
mod aarch64;
#[cfg(target_arch = "x86_64")]
mod x86;

use pqcore_hash::multibuffer::LANES;

/// Returns whether a four-way SHA-256 kernel exists on this CPU.
pub(crate) fn sha256_available() -> bool {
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

/// Returns whether a four-way SHA-512 kernel exists on this CPU.
pub(crate) fn sha512_available() -> bool {
    sha256_available()
}

/// Compresses four SHA-256 blocks into four chaining values.
///
/// Only call after [`sha256_available`] returned `true`.
pub(crate) fn sha256_compress_x4(state: &mut [[u32; 8]; LANES], blocks: &[[u8; 64]; LANES]) {
    #[cfg(target_arch = "x86_64")]
    {
        if x86::avx2_supported() {
            // SAFETY: AVX2 is supported on this CPU and enabled by the OS
            // (checked by `avx2_supported`), and both arrays are fully
            // initialized with their lengths fixed by the type.
            unsafe { x86::sha256_compress4(state, blocks) };
        }
    }
    #[cfg(target_arch = "aarch64")]
    {
        // SAFETY: NEON is part of the aarch64 baseline and both arrays are
        // fully initialized with their lengths fixed by the type.
        unsafe { aarch64::sha256_compress4(state, blocks) };
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        let _ = (state, blocks);
    }
}

/// Compresses four SHA-512 blocks into four chaining values.
///
/// Only call after [`sha512_available`] returned `true`.
pub(crate) fn sha512_compress_x4(state: &mut [[u64; 8]; LANES], blocks: &[[u8; 128]; LANES]) {
    #[cfg(target_arch = "x86_64")]
    {
        if x86::avx2_supported() {
            // SAFETY: AVX2 is supported on this CPU and enabled by the OS
            // (checked by `avx2_supported`), and both arrays are fully
            // initialized with their lengths fixed by the type.
            unsafe { x86::sha512_compress4(state, blocks) };
        }
    }
    #[cfg(target_arch = "aarch64")]
    {
        // SAFETY: NEON is part of the aarch64 baseline and both arrays are
        // fully initialized with their lengths fixed by the type.
        unsafe { aarch64::sha512_compress4(state, blocks) };
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        let _ = (state, blocks);
    }
}
