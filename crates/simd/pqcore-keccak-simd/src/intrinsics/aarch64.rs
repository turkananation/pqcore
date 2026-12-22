//! aarch64 NEON two-buffer Keccak-f\[1600\] kernel.
//!
//! Two independent states are transposed into 25 128-bit lane vectors and all
//! 24 rounds run on the lane vectors. NEON is mandatory on aarch64, so the
//! kernel needs no runtime detection; the `#[target_feature(enable = "neon")]`
//! attribute is still required by the intrinsic API.

use core::arch::aarch64::{
    uint64x2_t, vbicq_u64, vdupq_n_u64, veorq_u64, vld1q_u64, vorrq_u64, vshlq_n_u64, vshrq_n_u64,
    vst1q_u64,
};

use super::LANES;
use crate::ROUND_CONSTANTS;

/// Rotates each 64-bit lane left by a compile-time amount.
macro_rules! rotl {
    ($value:expr, 0) => {
        $value
    };
    ($value:expr, $amount:literal) => {
        vorrq_u64(
            vshlq_n_u64::<$amount>($value),
            vshrq_n_u64::<{ 64 - $amount }>($value),
        )
    };
}

#[target_feature(enable = "neon")]
fn xor(first: uint64x2_t, second: uint64x2_t) -> uint64x2_t {
    veorq_u64(first, second)
}

#[target_feature(enable = "neon")]
fn xor5(
    first: uint64x2_t,
    second: uint64x2_t,
    third: uint64x2_t,
    fourth: uint64x2_t,
    fifth: uint64x2_t,
) -> uint64x2_t {
    xor(xor(xor(xor(first, second), third), fourth), fifth)
}

#[target_feature(enable = "neon")]
fn chi_lane(first: uint64x2_t, second: uint64x2_t, third: uint64x2_t) -> uint64x2_t {
    veorq_u64(first, vbicq_u64(third, second))
}

#[rustfmt::skip]
#[target_feature(enable = "neon")]
fn theta(lanes: [uint64x2_t; LANES]) -> [uint64x2_t; LANES] {
    let [l0, l1, l2, l3, l4, l5, l6, l7, l8, l9, l10, l11, l12, l13, l14, l15, l16, l17, l18, l19, l20, l21, l22, l23, l24] = lanes;
    let c0 = xor5(l0, l5, l10, l15, l20);
    let c1 = xor5(l1, l6, l11, l16, l21);
    let c2 = xor5(l2, l7, l12, l17, l22);
    let c3 = xor5(l3, l8, l13, l18, l23);
    let c4 = xor5(l4, l9, l14, l19, l24);
    let d0 = xor(c4, rotl!(c1, 1));
    let d1 = xor(c0, rotl!(c2, 1));
    let d2 = xor(c1, rotl!(c3, 1));
    let d3 = xor(c2, rotl!(c4, 1));
    let d4 = xor(c3, rotl!(c0, 1));
    [xor(l0, d0), xor(l1, d1), xor(l2, d2), xor(l3, d3), xor(l4, d4),
     xor(l5, d0), xor(l6, d1), xor(l7, d2), xor(l8, d3), xor(l9, d4),
     xor(l10, d0), xor(l11, d1), xor(l12, d2), xor(l13, d3), xor(l14, d4),
     xor(l15, d0), xor(l16, d1), xor(l17, d2), xor(l18, d3), xor(l19, d4),
     xor(l20, d0), xor(l21, d1), xor(l22, d2), xor(l23, d3), xor(l24, d4)]
}

#[rustfmt::skip]
#[target_feature(enable = "neon")]
fn rho_pi(lanes: [uint64x2_t; LANES]) -> [uint64x2_t; LANES] {
    let [l0, l1, l2, l3, l4, l5, l6, l7, l8, l9, l10, l11, l12, l13, l14, l15, l16, l17, l18, l19, l20, l21, l22, l23, l24] = lanes;
    [l0, rotl!(l6, 44), rotl!(l12, 43), rotl!(l18, 21), rotl!(l24, 14),
     rotl!(l3, 28), rotl!(l9, 20), rotl!(l10, 3), rotl!(l16, 45), rotl!(l22, 61),
     rotl!(l1, 1), rotl!(l7, 6), rotl!(l13, 25), rotl!(l19, 8), rotl!(l20, 18),
     rotl!(l4, 27), rotl!(l5, 36), rotl!(l11, 10), rotl!(l17, 15), rotl!(l23, 56),
     rotl!(l2, 62), rotl!(l8, 55), rotl!(l14, 39), rotl!(l15, 41), rotl!(l21, 2)]
}

#[rustfmt::skip]
#[target_feature(enable = "neon")]
fn chi(lanes: [uint64x2_t; LANES]) -> [uint64x2_t; LANES] {
    let [l0, l1, l2, l3, l4, l5, l6, l7, l8, l9, l10, l11, l12, l13, l14, l15, l16, l17, l18, l19, l20, l21, l22, l23, l24] = lanes;
    [chi_lane(l0, l1, l2), chi_lane(l1, l2, l3), chi_lane(l2, l3, l4), chi_lane(l3, l4, l0), chi_lane(l4, l0, l1),
     chi_lane(l5, l6, l7), chi_lane(l6, l7, l8), chi_lane(l7, l8, l9), chi_lane(l8, l9, l5), chi_lane(l9, l5, l6),
     chi_lane(l10, l11, l12), chi_lane(l11, l12, l13), chi_lane(l12, l13, l14), chi_lane(l13, l14, l10), chi_lane(l14, l10, l11),
     chi_lane(l15, l16, l17), chi_lane(l16, l17, l18), chi_lane(l17, l18, l19), chi_lane(l18, l19, l15), chi_lane(l19, l15, l16),
     chi_lane(l20, l21, l22), chi_lane(l21, l22, l23), chi_lane(l22, l23, l24), chi_lane(l23, l24, l20), chi_lane(l24, l20, l21)]
}

#[target_feature(enable = "neon")]
fn iota(lanes: [uint64x2_t; LANES], round_constant: u64) -> [uint64x2_t; LANES] {
    let [
        l0,
        l1,
        l2,
        l3,
        l4,
        l5,
        l6,
        l7,
        l8,
        l9,
        l10,
        l11,
        l12,
        l13,
        l14,
        l15,
        l16,
        l17,
        l18,
        l19,
        l20,
        l21,
        l22,
        l23,
        l24,
    ] = lanes;
    let constant = vdupq_n_u64(round_constant);
    [
        xor(l0, constant),
        l1,
        l2,
        l3,
        l4,
        l5,
        l6,
        l7,
        l8,
        l9,
        l10,
        l11,
        l12,
        l13,
        l14,
        l15,
        l16,
        l17,
        l18,
        l19,
        l20,
        l21,
        l22,
        l23,
        l24,
    ]
}

#[target_feature(enable = "neon")]
fn round(lanes: [uint64x2_t; LANES], round_constant: u64) -> [uint64x2_t; LANES] {
    iota(chi(rho_pi(theta(lanes))), round_constant)
}

/// Permutes two independent states held lane-major in `flat`.
///
/// # Safety
///
/// `flat` must be exactly `LANES * 2` initialized `u64` values. NEON is
/// mandatory on aarch64, so no CPU check is required.
#[target_feature(enable = "neon")]
pub(super) unsafe fn permute2(flat: &mut [u64]) {
    let (groups, remainder) = flat.as_chunks_mut::<2>();
    if groups.len() != LANES || !remainder.is_empty() {
        return;
    }
    let mut state = [vdupq_n_u64(0); LANES];
    for (slot, group) in state.iter_mut().zip(groups.iter()) {
        // SAFETY: `group` is a [u64; 2], i.e. 16 readable bytes.
        *slot = unsafe { vld1q_u64(group.as_ptr()) };
    }
    for constant in ROUND_CONSTANTS {
        state = round(state, constant);
    }
    for (group, value) in groups.iter_mut().zip(state.iter()) {
        // SAFETY: `group` is a [u64; 2], i.e. 16 writable bytes.
        unsafe { vst1q_u64(group.as_mut_ptr(), *value) };
    }
}

#[cfg(test)]
mod tests {
    use super::permute2;
    use pqcore_hash::keccak::{State, keccak_f1600};

    fn seed() -> State {
        core::array::from_fn(|index| {
            u64::try_from(index.wrapping_add(1))
                .unwrap_or(0)
                .wrapping_mul(0x0102_0304_0506_0708)
        })
    }

    #[test]
    fn neon_matches_scalar_for_two_copies() {
        let input = seed();
        let mut flat = [0_u64; 50];
        for (lane, group) in flat.as_chunks_mut::<2>().0.iter_mut().enumerate() {
            let value = input.get(lane).copied().unwrap_or(0);
            *group = [value; 2];
        }
        // SAFETY: NEON is part of the aarch64 baseline and the buffer holds 50
        // initialized u64 values.
        unsafe { permute2(&mut flat) };
        let mut expected = input;
        keccak_f1600(&mut expected);
        for (lane, group) in flat.as_chunks::<2>().0.iter().enumerate() {
            let want = expected.get(lane).copied().unwrap_or(0);
            for value in group {
                assert_eq!(*value, want, "lane {lane}");
            }
        }
    }
}
