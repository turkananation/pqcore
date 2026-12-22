//! Lane-structured ML-KEM polynomial backend.
//!
//! This crate is a separate, `no_std`, allocation-free, safe-Rust backend for
//! the [`pqcore_math::MlKemKernel`] contract. It batches independent
//! butterflies and multiply-accumulate pairs into fixed-size lane groups so
//! compilers can auto-vectorize the arithmetic, and an isolated `intrinsics`
//! module provides explicit AVX2 kernels on x86_64 with the lane code as the
//! scalar fallback. No speedup or side-channel claim is made; the evidence is
//! bit-identical differential testing against the portable scalar reference
//! kernel.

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

use pqcore_math::mlkem::{
    Poly, field_add, field_mul, field_sub, reduce_poly, sample_cbd as portable_sample_cbd,
};
use pqcore_math::{MlKemKernel, PortableMlKemKernel};
use pqcore_types::error::Result;

mod intrinsics;

const LANES: usize = 4;
pub(crate) const INV128: u16 = 3303;
pub(crate) const ZETAS: [u16; 128] = [
    1, 1729, 2580, 3289, 2642, 630, 1897, 848, 1062, 1919, 193, 797, 2786, 3260, 569, 1746, 296,
    2447, 1339, 1476, 3046, 56, 2240, 1333, 1426, 2094, 535, 2882, 2393, 2879, 1974, 821, 289, 331,
    3253, 1756, 1197, 2304, 2277, 2055, 650, 1977, 2513, 632, 2865, 33, 1320, 1915, 2319, 1435,
    807, 452, 1438, 2868, 1534, 2402, 2647, 2617, 1481, 648, 2474, 3110, 1227, 910, 17, 2761, 583,
    2649, 1637, 723, 2288, 1100, 1409, 2662, 3281, 233, 756, 2156, 3015, 3050, 1703, 1651, 2789,
    1789, 1847, 952, 1461, 2687, 939, 2308, 2437, 2388, 733, 2337, 268, 641, 1584, 2298, 2037,
    3220, 375, 2549, 2090, 1645, 1063, 319, 2773, 757, 2099, 561, 2466, 2594, 2804, 1092, 403,
    1026, 1143, 2150, 2775, 886, 1722, 1212, 1874, 1029, 2110, 2935, 885, 2154,
];

pub(crate) const GAMMAS: [u16; 128] = [
    17, 3312, 2761, 568, 583, 2746, 2649, 680, 1637, 1692, 723, 2606, 2288, 1041, 1100, 2229, 1409,
    1920, 2662, 667, 3281, 48, 233, 3096, 756, 2573, 2156, 1173, 3015, 314, 3050, 279, 1703, 1626,
    1651, 1678, 2789, 540, 1789, 1540, 1847, 1482, 952, 2377, 1461, 1868, 2687, 642, 939, 2390,
    2308, 1021, 2437, 892, 2388, 941, 733, 2596, 2337, 992, 268, 3061, 641, 2688, 1584, 1745, 2298,
    1031, 2037, 1292, 3220, 109, 375, 2954, 2549, 780, 2090, 1239, 1645, 1684, 1063, 2266, 319,
    3010, 2773, 556, 757, 2572, 2099, 1230, 561, 2768, 2466, 863, 2594, 735, 2804, 525, 1092, 2237,
    403, 2926, 1026, 2303, 1143, 2186, 2150, 1179, 2775, 554, 886, 2443, 1722, 1607, 1212, 2117,
    1874, 1455, 1029, 2300, 2110, 1219, 2935, 394, 885, 2444, 2154, 1175,
];

/// Safe lane-structured backend implementing [`MlKemKernel`].
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct SimdMlKemKernel;

impl SimdMlKemKernel {
    /// Creates the stateless backend.
    pub const fn new() -> Self {
        Self
    }
}

fn early_butterfly(low: &mut u16, high: &mut u16, zeta: u16) {
    let product = field_mul(zeta, *high);
    let current = *low;
    *high = field_sub(current, product);
    *low = field_add(current, product);
}

fn late_butterfly(low: &mut u16, high: &mut u16, zeta: u16) {
    let current = *low;
    let other = *high;
    *low = field_add(current, other);
    *high = field_mul(zeta, field_sub(other, current));
}

fn butterfly_chunk<const EARLY: bool>(even: &mut [u16; LANES], odd: &mut [u16; LANES], zeta: u16) {
    for (low, high) in even.iter_mut().zip(odd.iter_mut()) {
        if EARLY {
            early_butterfly(low, high, zeta);
        } else {
            late_butterfly(low, high, zeta);
        }
    }
}

fn butterfly_block<const EARLY: bool>(even: &mut [u16], odd: &mut [u16], zeta: u16) {
    let (even_chunks, even_tail) = even.as_chunks_mut::<LANES>();
    let (odd_chunks, odd_tail) = odd.as_chunks_mut::<LANES>();
    for (even_chunk, odd_chunk) in even_chunks.iter_mut().zip(odd_chunks.iter_mut()) {
        butterfly_chunk::<EARLY>(even_chunk, odd_chunk, zeta);
    }
    for (low, high) in even_tail.iter_mut().zip(odd_tail.iter_mut()) {
        if EARLY {
            early_butterfly(low, high, zeta);
        } else {
            late_butterfly(low, high, zeta);
        }
    }
}

fn forward_layer(
    poly: &mut Poly,
    length: usize,
    zetas: &mut impl Iterator<Item = u16>,
    vectorized: bool,
) {
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    if intrinsics::forward_layer(poly, length, zetas, vectorized) {
        return;
    }
    let _ = vectorized;
    let step = length.wrapping_mul(2);
    for block in poly.chunks_mut(step) {
        let zeta = zetas.next().unwrap_or(0);
        let (even, odd) = block.split_at_mut(length);
        butterfly_block::<true>(even, odd, zeta);
    }
}

fn inverse_layer(
    poly: &mut Poly,
    length: usize,
    zetas: &mut impl Iterator<Item = u16>,
    vectorized: bool,
) {
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    if intrinsics::inverse_layer(poly, length, zetas, vectorized) {
        return;
    }
    let _ = vectorized;
    let step = length.wrapping_mul(2);
    for block in poly.chunks_mut(step) {
        let zeta = zetas.next().unwrap_or(0);
        let (even, odd) = block.split_at_mut(length);
        butterfly_block::<false>(even, odd, zeta);
    }
}

impl MlKemKernel for SimdMlKemKernel {
    fn ntt(&self, poly: &mut Poly) -> Result<()> {
        let accelerated = intrinsics::accelerated_available();
        let mut zetas = ZETAS.iter().skip(1).copied();
        let mut length = 128_usize;
        while length >= 2 {
            forward_layer(
                poly,
                length,
                &mut zetas,
                accelerated && length >= intrinsics::vector_width(),
            );
            length = length.wrapping_shr(1);
        }
        Ok(())
    }

    fn inv_ntt(&self, poly: &mut Poly) -> Result<()> {
        let accelerated = intrinsics::accelerated_available();
        let mut zetas = ZETAS.iter().skip(1).rev().copied();
        let mut length = 2_usize;
        while length <= 128 {
            inverse_layer(
                poly,
                length,
                &mut zetas,
                accelerated && length >= intrinsics::vector_width(),
            );
            length = length.wrapping_mul(2);
        }
        scale_poly(poly);
        Ok(())
    }

    fn base_mul_add(&self, accumulator: &mut Poly, left: &Poly, right: &Poly) -> Result<()> {
        if intrinsics::base_mul_add(accumulator, left, right) {
            return Ok(());
        }
        let left_pairs = left.as_chunks::<2>().0;
        let right_pairs = right.as_chunks::<2>().0;
        let output_pairs = accumulator.as_chunks_mut::<2>().0;
        for (((left_pair, right_pair), &gamma), output_pair) in left_pairs
            .iter()
            .zip(right_pairs.iter())
            .zip(GAMMAS.iter())
            .zip(output_pairs.iter_mut())
        {
            multiply_pair(output_pair, left_pair, right_pair, gamma);
        }
        Ok(())
    }

    fn reduce(&self, poly: &mut Poly) -> Result<()> {
        if !intrinsics::reduce(poly) {
            reduce_poly(poly);
        }
        Ok(())
    }

    fn add_assign(&self, poly: &mut Poly, addend: &Poly) -> Result<()> {
        if !intrinsics::add_assign(poly, addend) {
            PortableMlKemKernel::new().add_assign(poly, addend)?;
        }
        Ok(())
    }

    fn sub_assign(&self, poly: &mut Poly, subtrahend: &Poly) -> Result<()> {
        if !intrinsics::sub_assign(poly, subtrahend) {
            PortableMlKemKernel::new().sub_assign(poly, subtrahend)?;
        }
        Ok(())
    }

    fn sample_cbd(&self, bytes: &[u8], eta: u32, poly: &mut Poly) -> Result<()> {
        portable_sample_cbd(bytes, eta, poly)
    }
}

fn multiply_pair(output: &mut [u16; 2], left: &[u16; 2], right: &[u16; 2], gamma: u16) {
    let [a0, a1] = *left;
    let [b0, b1] = *right;
    let first = field_add(field_mul(a0, b0), field_mul(field_mul(a1, b1), gamma));
    let second = field_add(field_mul(a0, b1), field_mul(a1, b0));
    let [slot0, slot1] = output;
    *slot0 = slot0.wrapping_add(first);
    *slot1 = slot1.wrapping_add(second);
}

fn scale_poly(poly: &mut Poly) {
    if intrinsics::scale(poly, INV128) {
        return;
    }
    for value in poly.iter_mut() {
        *value = field_mul(*value, INV128);
    }
}
