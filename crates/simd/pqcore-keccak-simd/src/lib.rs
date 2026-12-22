//! Lane-structured multi-buffer Keccak backend.
//!
//! This crate is a separate, `no_std`, allocation-free, safe-Rust backend for
//! the [`pqcore_hash::KeccakKernel`] contract. Keccak-f\[1600\] is serial
//! within one state, so the acceleration surface is several independent
//! states: [`SimdKeccakKernel::permute_x2`] and
//! [`SimdKeccakKernel::permute_x4`] transpose two or four states into a
//! lane-major buffer and run each round over adjacent lane groups, which the
//! compiler can auto-vectorize.
//!
//! The `intrinsics` module adds explicit AVX2 (x86_64) and NEON (aarch64)
//! kernels behind safe dispatch with a scalar fallback; it is the only module
//! containing `unsafe`. No speedup or side-channel claim is made; the evidence
//! is bit-identical differential testing against the scalar permutation.

#![no_std]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::unreachable,
    clippy::todo,
    clippy::unimplemented,
    clippy::indexing_slicing
)]

use pqcore_hash::KeccakKernel;
use pqcore_hash::keccak::{STATE_LANES, State, keccak_f1600};
use pqcore_secret::zeroize_volatile_u64;
use pqcore_types::Result;

mod intrinsics;
pub mod multibuffer;

const ROUNDS: usize = 24;

pub(crate) const ROUND_CONSTANTS: [u64; ROUNDS] = [
    0x0000_0000_0000_0001,
    0x0000_0000_0000_8082,
    0x8000_0000_0000_808A,
    0x8000_0000_8000_8000,
    0x0000_0000_0000_808B,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8009,
    0x0000_0000_0000_008A,
    0x0000_0000_0000_0088,
    0x0000_0000_8000_8009,
    0x0000_0000_8000_000A,
    0x0000_0000_8000_808B,
    0x8000_0000_0000_008B,
    0x8000_0000_0000_8089,
    0x8000_0000_0000_8003,
    0x8000_0000_0000_8002,
    0x8000_0000_0000_0080,
    0x0000_0000_0000_800A,
    0x8000_0000_8000_000A,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8080,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8008,
];

/// Maximum number of independent states handled by one multi-buffer call.
pub const LANES: usize = 4;

/// Safe lane-structured multi-buffer Keccak kernel.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct SimdKeccakKernel;

impl SimdKeccakKernel {
    /// Creates the stateless backend.
    pub const fn new() -> Self {
        Self
    }
}

#[inline(always)]
fn xor<const W: usize>(first: [u64; W], second: [u64; W]) -> [u64; W] {
    let mut out = [0_u64; W];
    for ((slot, first), second) in out.iter_mut().zip(first.iter()).zip(second.iter()) {
        *slot = *first ^ *second;
    }
    out
}

#[inline(always)]
fn xor5<const W: usize>(
    first: [u64; W],
    second: [u64; W],
    third: [u64; W],
    fourth: [u64; W],
    fifth: [u64; W],
) -> [u64; W] {
    xor(xor(xor(xor(first, second), third), fourth), fifth)
}

#[inline(always)]
fn rotl<const W: usize>(value: [u64; W], rotation: u32) -> [u64; W] {
    let mut out = [0_u64; W];
    for (slot, value) in out.iter_mut().zip(value.iter()) {
        *slot = value.rotate_left(rotation);
    }
    out
}

#[inline(always)]
fn chi_lane<const W: usize>(first: [u64; W], second: [u64; W], third: [u64; W]) -> [u64; W] {
    let mut out = [0_u64; W];
    for (((slot, first), second), third) in out
        .iter_mut()
        .zip(first.iter())
        .zip(second.iter())
        .zip(third.iter())
    {
        *slot = *first ^ ((!*second) & *third);
    }
    out
}

#[rustfmt::skip]
#[inline(always)]
fn theta<const W: usize>(lanes: [[u64; W]; STATE_LANES]) -> [[u64; W]; STATE_LANES] {
    let [l0, l1, l2, l3, l4, l5, l6, l7, l8, l9, l10, l11, l12, l13, l14, l15, l16, l17, l18, l19, l20, l21, l22, l23, l24] = lanes;
    let c0 = xor5(l0, l5, l10, l15, l20);
    let c1 = xor5(l1, l6, l11, l16, l21);
    let c2 = xor5(l2, l7, l12, l17, l22);
    let c3 = xor5(l3, l8, l13, l18, l23);
    let c4 = xor5(l4, l9, l14, l19, l24);
    let d0 = xor(c4, rotl(c1, 1));
    let d1 = xor(c0, rotl(c2, 1));
    let d2 = xor(c1, rotl(c3, 1));
    let d3 = xor(c2, rotl(c4, 1));
    let d4 = xor(c3, rotl(c0, 1));
    [xor(l0, d0), xor(l1, d1), xor(l2, d2), xor(l3, d3), xor(l4, d4),
     xor(l5, d0), xor(l6, d1), xor(l7, d2), xor(l8, d3), xor(l9, d4),
     xor(l10, d0), xor(l11, d1), xor(l12, d2), xor(l13, d3), xor(l14, d4),
     xor(l15, d0), xor(l16, d1), xor(l17, d2), xor(l18, d3), xor(l19, d4),
     xor(l20, d0), xor(l21, d1), xor(l22, d2), xor(l23, d3), xor(l24, d4)]
}

#[rustfmt::skip]
#[inline(always)]
fn rho_pi<const W: usize>(lanes: [[u64; W]; STATE_LANES]) -> [[u64; W]; STATE_LANES] {
    let [l0, l1, l2, l3, l4, l5, l6, l7, l8, l9, l10, l11, l12, l13, l14, l15, l16, l17, l18, l19, l20, l21, l22, l23, l24] = lanes;
    [l0, rotl(l6, 44), rotl(l12, 43), rotl(l18, 21), rotl(l24, 14),
     rotl(l3, 28), rotl(l9, 20), rotl(l10, 3), rotl(l16, 45), rotl(l22, 61),
     rotl(l1, 1), rotl(l7, 6), rotl(l13, 25), rotl(l19, 8), rotl(l20, 18),
     rotl(l4, 27), rotl(l5, 36), rotl(l11, 10), rotl(l17, 15), rotl(l23, 56),
     rotl(l2, 62), rotl(l8, 55), rotl(l14, 39), rotl(l15, 41), rotl(l21, 2)]
}

#[rustfmt::skip]
#[inline(always)]
fn chi<const W: usize>(lanes: [[u64; W]; STATE_LANES]) -> [[u64; W]; STATE_LANES] {
    let [l0, l1, l2, l3, l4, l5, l6, l7, l8, l9, l10, l11, l12, l13, l14, l15, l16, l17, l18, l19, l20, l21, l22, l23, l24] = lanes;
    [chi_lane(l0, l1, l2), chi_lane(l1, l2, l3), chi_lane(l2, l3, l4), chi_lane(l3, l4, l0), chi_lane(l4, l0, l1),
     chi_lane(l5, l6, l7), chi_lane(l6, l7, l8), chi_lane(l7, l8, l9), chi_lane(l8, l9, l5), chi_lane(l9, l5, l6),
     chi_lane(l10, l11, l12), chi_lane(l11, l12, l13), chi_lane(l12, l13, l14), chi_lane(l13, l14, l10), chi_lane(l14, l10, l11),
     chi_lane(l15, l16, l17), chi_lane(l16, l17, l18), chi_lane(l17, l18, l19), chi_lane(l18, l19, l15), chi_lane(l19, l15, l16),
     chi_lane(l20, l21, l22), chi_lane(l21, l22, l23), chi_lane(l22, l23, l24), chi_lane(l23, l24, l20), chi_lane(l24, l20, l21)]
}

#[inline(always)]
fn iota<const W: usize>(
    lanes: [[u64; W]; STATE_LANES],
    round_constant: u64,
) -> [[u64; W]; STATE_LANES] {
    let mut lanes = lanes;
    if let Some(first) = lanes.first_mut() {
        for value in first.iter_mut() {
            *value ^= round_constant;
        }
    }
    lanes
}

fn permute_direct<const W: usize>(lanes: &mut [[u64; W]; STATE_LANES]) -> Result<()> {
    let mut current = *lanes;
    for constant in ROUND_CONSTANTS {
        current = iota(chi(rho_pi(theta(current))), constant);
    }
    *lanes = current;
    Ok(())
}

fn states_to_lanes<const N: usize>(states: &[&mut State; N]) -> [[u64; N]; STATE_LANES] {
    let mut lanes = [[0_u64; N]; STATE_LANES];
    for (index, lane) in lanes.iter_mut().enumerate() {
        for (slot, state) in lane.iter_mut().zip(states.iter()) {
            if let Some(value) = state.get(index) {
                *slot = *value;
            }
        }
    }
    lanes
}

fn lanes_to_states<const N: usize>(lanes: &[[u64; N]; STATE_LANES], states: [&mut State; N]) {
    for (position, state) in states.into_iter().enumerate() {
        for (index, lane) in lanes.iter().enumerate() {
            if let (Some(value), Some(slot)) = (lane.get(position), state.get_mut(index)) {
                *slot = *value;
            }
        }
    }
}

fn permute_batch<const W: usize>(states: [&mut State; W]) -> Result<()> {
    let mut lanes = states_to_lanes(&states);
    permute_lanes_dispatch(&mut lanes)?;
    lanes_to_states(&lanes, states);
    for lane in lanes.iter_mut() {
        zeroize_volatile_u64(lane);
    }
    Ok(())
}

/// Runs the widest available kernel for `lanes`, falling back to scalar.
fn permute_lanes_dispatch<const WIDTH: usize>(
    lanes: &mut [[u64; WIDTH]; STATE_LANES],
) -> Result<()> {
    let flat = lanes.as_flattened_mut();
    if intrinsics::permute_lanes4(flat) || intrinsics::permute_lanes2(flat) {
        return Ok(());
    }
    permute_direct(lanes)
}

impl KeccakKernel for SimdKeccakKernel {
    fn permute(&self, state: &mut State) -> Result<()> {
        keccak_f1600(state);
        Ok(())
    }

    fn permute_x2(&self, states: [&mut State; 2]) -> Result<()> {
        permute_batch(states)
    }

    fn permute_x4(&self, states: [&mut State; 4]) -> Result<()> {
        permute_batch(states)
    }

    fn permute_lanes<const WIDTH: usize>(
        &self,
        lanes: &mut [[u64; WIDTH]; STATE_LANES],
    ) -> Result<()> {
        permute_lanes_dispatch(lanes)
    }
}

#[cfg(test)]
mod tests {
    use super::{ROUND_CONSTANTS, STATE_LANES, chi, iota, permute_direct, rho_pi, theta};
    use pqcore_hash::keccak::{State, keccak_f1600};
    use pqcore_types::Result;

    fn init_state() -> State {
        core::array::from_fn(|index| {
            u64::try_from(index.wrapping_add(1))
                .unwrap_or(0)
                .wrapping_mul(0x0123_4567_89AB_CDEF)
        })
    }

    const AFTER_THETA: [u64; STATE_LANES] = [
        0x10dc97fa507bde84,
        0x19343332200f74c7,
        0x1e3481ed9b7674c3,
        0x24871bf5199e9493,
        0x177aa077098fb001,
        0x172c72f0e3d6c0f1,
        0x1c845c29f0ea4e90,
        0x14477ae74b2b7276,
        0x2a377ec8e83b9e48,
        0x19aa4d79d962befc,
        0x1d7c29ef33b1ca2e,
        0x16d5f9274755482d,
        0x1397d79afbcc682d,
        0x2fe7c5c2b854e03d,
        0x03dbea63a8c5a4ab,
        0x03cb84e5436ccd9b,
        0x0825221d173043c6,
        0x0927b09ca86167c0,
        0x359428c408f1eb92,
        0x040b976478b8a306,
        0x061b63e392c7f7f0,
        0x02754f18e79b5d93,
        0x07766d96581a9d77,
        0x3b448fdfd72aed47,
        0x0ebb3c6ec813a9fd,
    ];

    fn lanes_of(state: &State) -> [[u64; 1]; STATE_LANES] {
        core::array::from_fn(|index| [state.get(index).copied().unwrap_or(0)])
    }

    fn flattened(lanes: &[[u64; 1]; STATE_LANES]) -> [u64; STATE_LANES] {
        core::array::from_fn(|index| {
            lanes
                .get(index)
                .and_then(|lane| lane.first())
                .copied()
                .unwrap_or(0)
        })
    }

    #[test]
    fn one_lane_matches_scalar() -> Result<()> {
        let mut scalar = init_state();
        keccak_f1600(&mut scalar);
        let mut lanes = lanes_of(&init_state());
        permute_direct(&mut lanes)?;
        for (index, lane) in lanes.iter().enumerate() {
            assert_eq!(lane.first().copied(), scalar.get(index).copied());
        }
        Ok(())
    }

    #[test]
    fn one_round_matches_expected() {
        let constant = ROUND_CONSTANTS.first().copied().unwrap_or(0);
        let lanes = iota(chi(rho_pi(theta(lanes_of(&init_state())))), constant);
        assert_eq!(
            flattened(&lanes),
            [
                0x53dcffeeea479e55,
                0xbc6917e90580bf0f,
                0xa45bc89c368596f4,
                0x08451bc762462e85,
                0x6b3ab204efff42a4,
                0x79f9a019224630ef,
                0xd785162fcf803822,
                0x0b6743cbd68e0078,
                0x1969e14d940b82f7,
                0x66eadb900682d9ae,
                0xb6486664701dab84,
                0x1b59fdea4a7c9d81,
                0x0178a2c73d1fd7e2,
                0x3bf74018b8bde786,
                0x8e18d28d55000c6c,
                0xfacced8c0d9b4552,
                0xb5664f31d0072f8e,
                0x50d59d9219379e37,
                0x600a6d30b3c8d191,
                0x421b469ead9300e1,
                0x854f647bef5cbd20,
                0xbd1c39b9767cd7cd,
                0x62965de1e591059c,
                0x1f93361ff79943b6,
                0x29c527e79e4d7683,
            ]
        );
    }

    #[test]
    fn two_lanes_match_scalar() -> Result<()> {
        let states = [init_state(), [u64::MAX; STATE_LANES]];
        let mut lanes = [[0_u64; 2]; STATE_LANES];
        for (index, lane) in lanes.iter_mut().enumerate() {
            for (slot, state) in lane.iter_mut().zip(states.iter()) {
                *slot = state.get(index).copied().unwrap_or(0);
            }
        }
        permute_direct(&mut lanes)?;
        for (position, state) in states.iter().enumerate() {
            let mut scalar = *state;
            keccak_f1600(&mut scalar);
            for (index, lane) in lanes.iter().enumerate() {
                assert_eq!(
                    lane.get(position).copied(),
                    scalar.get(index).copied(),
                    "position {position} index {index}"
                );
            }
        }
        Ok(())
    }

    #[test]
    fn two_lanes_are_elementwise_per_phase() {
        let state = init_state();
        let single: [[u64; 1]; STATE_LANES] =
            core::array::from_fn(|index| [state.get(index).copied().unwrap_or(0)]);
        let mut double = [[0_u64; 2]; STATE_LANES];
        for (index, lane) in double.iter_mut().enumerate() {
            let value = state.get(index).copied().unwrap_or(0);
            *lane = [value, value];
        }
        let compare =
            |actual: &[[u64; 2]; STATE_LANES], expected: &[[u64; 1]; STATE_LANES], phase: &str| {
                for (index, lane) in actual.iter().enumerate() {
                    let reference = expected
                        .get(index)
                        .and_then(|lane| lane.first())
                        .copied()
                        .unwrap_or(0);
                    assert_eq!(
                        lane.first().copied(),
                        Some(reference),
                        "{phase} index {index} slot0"
                    );
                    assert_eq!(
                        lane.get(1).copied(),
                        Some(reference),
                        "{phase} index {index} slot1"
                    );
                }
            };
        let mut expected = theta(single);
        let mut actual = theta(double);
        compare(&actual, &expected, "theta");
        expected = rho_pi(expected);
        actual = rho_pi(actual);
        compare(&actual, &expected, "rho");
        expected = chi(expected);
        actual = chi(actual);
        compare(&actual, &expected, "chi");
        let constant = ROUND_CONSTANTS.first().copied().unwrap_or(0);
        expected = iota(expected, constant);
        actual = iota(actual, constant);
        compare(&actual, &expected, "iota");
    }

    #[test]
    fn theta_matches_expected() {
        let lanes = theta(lanes_of(&init_state()));
        assert_eq!(flattened(&lanes), AFTER_THETA);
    }

    #[test]
    fn rho_matches_expected() {
        let lanes = rho_pi(lanes_of(&AFTER_THETA));
        assert_eq!(
            flattened(&lanes),
            [
                0x10dc97fa507bde84,
                0xa4e901c845c29f0e,
                0x6341689cbebcd7de,
                0x18811e3d7246b285,
                0xcf1bb204ea7f43ae,
                0x5199e949324871bf,
                0xd79d962befc19aa4,
                0xebe14f799d8e5170,
                0x0878c104a443a2e6,
                0xe0eecdb2cb0353ae,
                0x32686664401ee98e,
                0x11deb9d2cadc9d85,
                0x8570a9c07a5fcf8b,
                0x0b976478b8a30604,
                0x8f8e4b1fdfc0186d,
                0xb84c7d8008bbd503,
                0x3d6c0f1172c72f0e,
                0x57e49d1d5520b45b,
                0xd84e5430b3e00493,
                0x473b448fdfd72aed,
                0xc78d207b66dd9d30,
                0x24151bbf64741dcf,
                0x62d25581edf531d4,
                0xd99b36079709ca86,
                0x09d53c639e6d764c,
            ]
        );
    }
}
