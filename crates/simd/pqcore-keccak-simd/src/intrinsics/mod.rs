//! Architecture-specific Keccak-f\[1600\] multi-buffer kernels.
//!
//! This module is the only place in the crate that contains `unsafe` code.
//! Every intrinsic routine is a small `unsafe fn` with a documented `SAFETY`
//! contract; the safe dispatch functions below check the CPU before calling
//! them. The lane-major buffer is a flat `[u64]` slice so the dispatcher needs
//! no pointer cast outside this module.
//!
//! - x86_64: AVX2 four-buffer kernel, runtime-detected with CPUID/XGETBV.
//! - aarch64: NEON two-buffer kernel (NEON is mandatory on aarch64).
//!
//! All other targets and widths fall back to the scalar permutation in the
//! parent module.

#[cfg(target_arch = "aarch64")]
mod aarch64;
#[cfg(target_arch = "x86_64")]
mod x86;

use crate::STATE_LANES;

/// Lanes in one Keccak-f\[1600\] state.
const LANES: usize = STATE_LANES;

/// Runs the four-buffer kernel on a lane-major flat buffer when supported.
///
/// `flat` holds [`LANES`] consecutive lane groups of four `u64` values. Returns
/// `false` (leaving `flat` untouched) when the CPU does not support the
/// intrinsic path, so the caller can run the scalar fallback.
pub(crate) fn permute_lanes4(flat: &mut [u64]) -> bool {
    if flat.len() != LANES.wrapping_mul(4) {
        return false;
    }
    #[cfg(target_arch = "x86_64")]
    if x86::avx2_supported() {
        // SAFETY: AVX2 is supported on this CPU and the OS has enabled the
        // YMM state (checked by `avx2_supported`), and `flat` has exactly
        // LANES * 4 initialized u64 elements.
        unsafe { x86::permute4(flat) };
        return true;
    }
    #[cfg(target_arch = "aarch64")]
    {
        // NEON is 128-bit wide, so four buffers run as two independent
        // two-buffer groups. The de-interleave is a few loads and stores
        // compared with 24 permutation rounds.
        let mut low = [0_u64; LANES.wrapping_mul(2)];
        let mut high = [0_u64; LANES.wrapping_mul(2)];
        for (lane, group) in flat.as_chunks::<4>().0.iter().enumerate() {
            let [first, second, third, fourth] = *group;
            if let (Some(low_group), Some(high_group)) = (
                low.as_chunks_mut::<2>().0.get_mut(lane),
                high.as_chunks_mut::<2>().0.get_mut(lane),
            ) {
                *low_group = [first, second];
                *high_group = [third, fourth];
            }
        }
        // SAFETY: NEON is part of the aarch64 baseline and each buffer holds
        // exactly LANES * 2 initialized u64 values.
        // SAFETY: same contract for the second two-buffer group.
        unsafe { aarch64::permute2(&mut low) };
        // SAFETY: same contract for the second two-buffer group.
        unsafe { aarch64::permute2(&mut high) };
        for (lane, group) in flat.as_chunks_mut::<4>().0.iter_mut().enumerate() {
            let low_group = low.as_chunks::<2>().0.get(lane).copied().unwrap_or([0; 2]);
            let high_group = high.as_chunks::<2>().0.get(lane).copied().unwrap_or([0; 2]);
            let [first, second] = low_group;
            let [third, fourth] = high_group;
            *group = [first, second, third, fourth];
        }
        true
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        false
    }
}

/// Runs the two-buffer kernel on a lane-major flat buffer when supported.
///
/// `flat` holds [`LANES`] consecutive lane groups of two `u64` values. Returns
/// `false` (leaving `flat` untouched) when no intrinsic path exists.
pub(crate) fn permute_lanes2(flat: &mut [u64]) -> bool {
    if flat.len() != LANES.wrapping_mul(2) {
        return false;
    }
    #[cfg(target_arch = "aarch64")]
    {
        // SAFETY: NEON is part of the aarch64 baseline, and `flat` has exactly
        // LANES * 2 initialized u64 elements.
        unsafe { aarch64::permute2(flat) };
        true
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        false
    }
}
