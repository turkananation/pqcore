//! Lane-structured ML-DSA polynomial backend.
//!
//! This crate is a separate, `no_std`, allocation-free, safe-Rust backend for
//! the [`pqcore_mldsa::MlDsaKernel`] contract. It batches independent
//! butterflies and coefficient-wise operations into fixed-size lane groups so
//! compilers can auto-vectorize the arithmetic, and an isolated `intrinsics`
//! module provides explicit AVX2 kernels on x86_64 with the lane code as the
//! scalar fallback. No speedup or side-channel claim is made. The evidence is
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

use pqcore_mldsa::MlDsaKernel;
use pqcore_mldsa::ntt::{N, Poly, ZETAS};
use pqcore_mldsa::reduce::{
    INV_256, Q_I32, add_mod_q, caddq as to_canonical, csubq as subtract_q, mul_mod, reduce32,
    sub_mod_q,
};
use pqcore_types::Result;

mod intrinsics;

/// Width of one lane group.
///
/// Eight `i32` coefficients fill a 256-bit group, so the loops map cleanly
/// onto common vector widths while remaining plain scalar Rust.
const LANES: usize = 8;

/// Safe lane-structured backend implementing [`MlDsaKernel`].
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct SimdMlDsaKernel;

impl SimdMlDsaKernel {
    /// Creates the stateless backend.
    pub const fn new() -> Self {
        Self
    }
}

fn early_butterfly(low: &mut i32, high: &mut i32, twiddle: i32) {
    let product = mul_mod(twiddle, *high);
    let current = *low;
    *high = sub_mod_q(current, product);
    *low = add_mod_q(current, product);
}

fn late_butterfly(low: &mut i32, high: &mut i32, twiddle: i32) {
    let current = *low;
    let other = *high;
    *low = add_mod_q(current, other);
    *high = mul_mod(twiddle, sub_mod_q(current, other));
}

fn butterfly_chunk<const EARLY: bool>(
    even: &mut [i32; LANES],
    odd: &mut [i32; LANES],
    twiddle: i32,
) {
    for (low, high) in even.iter_mut().zip(odd.iter_mut()) {
        if EARLY {
            early_butterfly(low, high, twiddle);
        } else {
            late_butterfly(low, high, twiddle);
        }
    }
}

fn butterfly_block<const EARLY: bool>(even: &mut [i32], odd: &mut [i32], twiddle: i32) {
    let accelerated = if EARLY {
        intrinsics::butterfly_forward(even, odd, twiddle)
    } else {
        intrinsics::butterfly_inverse(even, odd, twiddle)
    };
    if accelerated {
        return;
    }
    let (even_chunks, even_tail) = even.as_chunks_mut::<LANES>();
    let (odd_chunks, odd_tail) = odd.as_chunks_mut::<LANES>();
    for (even_chunk, odd_chunk) in even_chunks.iter_mut().zip(odd_chunks.iter_mut()) {
        butterfly_chunk::<EARLY>(even_chunk, odd_chunk, twiddle);
    }
    for (low, high) in even_tail.iter_mut().zip(odd_tail.iter_mut()) {
        if EARLY {
            early_butterfly(low, high, twiddle);
        } else {
            late_butterfly(low, high, twiddle);
        }
    }
}

fn forward_layer(poly: &mut Poly, length: usize, zetas: &mut impl Iterator<Item = i32>) {
    let step = length.wrapping_mul(2);
    for block in poly.chunks_mut(step) {
        let twiddle = zetas.next().unwrap_or(0);
        let (even, odd) = block.split_at_mut(length);
        butterfly_block::<true>(even, odd, twiddle);
    }
}

fn inverse_layer(poly: &mut Poly, length: usize, zetas: &mut impl Iterator<Item = i32>) {
    let step = length.wrapping_mul(2);
    for block in poly.chunks_mut(step) {
        let twiddle = Q_I32.wrapping_sub(zetas.next().unwrap_or(0));
        let (even, odd) = block.split_at_mut(length);
        butterfly_block::<false>(even, odd, twiddle);
    }
}

fn scale(value: i32) -> i32 {
    mul_mod(INV_256, value)
}

fn scale_poly(poly: &mut Poly) {
    if intrinsics::scale(poly, INV_256) {
        return;
    }
    map_poly(poly, scale);
}

/// Applies `map` to every coefficient in lane-group order.
fn map_poly(poly: &mut Poly, map: fn(i32) -> i32) {
    let (chunks, tail) = poly.as_chunks_mut::<LANES>();
    for chunk in chunks.iter_mut() {
        for value in chunk.iter_mut() {
            *value = map(*value);
        }
    }
    for value in tail.iter_mut() {
        *value = map(*value);
    }
}

fn multiply_chunk(output: &mut [i32; LANES], left: &[i32; LANES], right: &[i32; LANES]) {
    for ((slot, a), b) in output.iter_mut().zip(left.iter()).zip(right.iter()) {
        *slot = mul_mod(*a, *b);
    }
}

impl MlDsaKernel for SimdMlDsaKernel {
    fn ntt(&self, poly: &mut Poly) -> Result<()> {
        let mut zetas = ZETAS.iter().skip(1).copied();
        let mut length = N.wrapping_shr(1);
        while length > 0 {
            forward_layer(poly, length, &mut zetas);
            length = length.wrapping_shr(1);
        }
        Ok(())
    }

    fn inv_ntt(&self, poly: &mut Poly) -> Result<()> {
        let mut zetas = ZETAS.iter().skip(1).rev().copied();
        let mut length = 1_usize;
        while length < N {
            inverse_layer(poly, length, &mut zetas);
            length = length.wrapping_shl(1);
        }
        scale_poly(poly);
        Ok(())
    }

    fn pointwise_mul(&self, output: &mut Poly, left: &Poly, right: &Poly) -> Result<()> {
        if intrinsics::pointwise_mul(output, left, right) {
            return Ok(());
        }
        let (left_chunks, left_tail) = left.as_chunks::<LANES>();
        let (right_chunks, right_tail) = right.as_chunks::<LANES>();
        let (output_chunks, output_tail) = output.as_chunks_mut::<LANES>();
        for ((output_chunk, left_chunk), right_chunk) in output_chunks
            .iter_mut()
            .zip(left_chunks.iter())
            .zip(right_chunks.iter())
        {
            multiply_chunk(output_chunk, left_chunk, right_chunk);
        }
        for ((slot, a), b) in output_tail
            .iter_mut()
            .zip(left_tail.iter())
            .zip(right_tail.iter())
        {
            *slot = mul_mod(*a, *b);
        }
        Ok(())
    }

    fn reduce(&self, poly: &mut Poly) -> Result<()> {
        if !intrinsics::reduce(poly) {
            map_poly(poly, reduce32);
        }
        Ok(())
    }

    fn caddq(&self, poly: &mut Poly) -> Result<()> {
        if !intrinsics::caddq(poly) {
            map_poly(poly, to_canonical);
        }
        Ok(())
    }

    fn csubq(&self, poly: &mut Poly) -> Result<()> {
        if !intrinsics::csubq(poly) {
            map_poly(poly, subtract_q);
        }
        Ok(())
    }
}
