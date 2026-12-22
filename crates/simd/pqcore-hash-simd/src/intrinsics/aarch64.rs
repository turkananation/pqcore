//! aarch64 NEON four-way SHA-2 compression kernels.
//!
//! NEON is 128 bits wide: SHA-256 fits four 32-bit lanes in one vector, while
//! SHA-512 runs as two independent two-lane groups of 64-bit lanes. NEON is
//! mandatory on aarch64, so the kernels need no runtime probe.

use core::arch::aarch64::{
    uint32x4_t, uint64x2_t, vaddq_u32, vaddq_u64, vandq_u32, vandq_u64, vbicq_u32, vbicq_u64,
    vdupq_n_u32, vdupq_n_u64, veorq_u32, veorq_u64, vld1q_u32, vld1q_u64, vshlq_n_u32, vshlq_n_u64,
    vshrq_n_u32, vshrq_n_u64, vst1q_u32,
};

use pqcore_hash::multibuffer::LANES;
use pqcore_hash::sha2::{K256, K512};

/// Rotates each 32-bit lane right by a compile-time amount.
macro_rules! rotr32 {
    ($value:expr, $amount:literal) => {
        veorq_u32(
            vshrq_n_u32::<$amount>($value),
            vshlq_n_u32::<{ 32 - $amount }>($value),
        )
    };
}

/// Rotates each 64-bit lane right by a compile-time amount.
macro_rules! rotr64 {
    ($value:expr, $amount:literal) => {
        veorq_u64(
            vshrq_n_u64::<$amount>($value),
            vshlq_n_u64::<{ 64 - $amount }>($value),
        )
    };
}

#[target_feature(enable = "neon")]
fn xor32(first: uint32x4_t, second: uint32x4_t) -> uint32x4_t {
    veorq_u32(first, second)
}

#[target_feature(enable = "neon")]
fn and32(first: uint32x4_t, second: uint32x4_t) -> uint32x4_t {
    vandq_u32(first, second)
}

#[target_feature(enable = "neon")]
fn add32(first: uint32x4_t, second: uint32x4_t) -> uint32x4_t {
    vaddq_u32(first, second)
}

#[target_feature(enable = "neon")]
fn xor64(first: uint64x2_t, second: uint64x2_t) -> uint64x2_t {
    veorq_u64(first, second)
}

#[target_feature(enable = "neon")]
fn and64(first: uint64x2_t, second: uint64x2_t) -> uint64x2_t {
    vandq_u64(first, second)
}

#[target_feature(enable = "neon")]
fn add64(first: uint64x2_t, second: uint64x2_t) -> uint64x2_t {
    vaddq_u64(first, second)
}

/// Gathers one 32-bit message word from each of the four blocks.
#[target_feature(enable = "neon")]
fn message32(blocks: &[[u8; 64]; LANES], index: usize) -> uint32x4_t {
    let mut words = [0_u32; LANES];
    for (slot, block) in words.iter_mut().zip(blocks.iter()) {
        *slot = u32::from_be_bytes(
            block
                .as_chunks::<4>()
                .0
                .get(index)
                .copied()
                .unwrap_or([0; 4]),
        );
    }
    let [w0, w1, w2, w3] = words;
    let words = [w0, w1, w2, w3];
    // SAFETY: `words` is 16 readable bytes.
    unsafe { vld1q_u32(words.as_ptr()) }
}

/// Gathers one SHA-256 state word from each of the four lanes.
#[target_feature(enable = "neon")]
fn state32(state: &[[u32; 8]; LANES], index: usize) -> uint32x4_t {
    let words = [
        state
            .first()
            .and_then(|lane| lane.get(index))
            .copied()
            .unwrap_or(0),
        state
            .get(1)
            .and_then(|lane| lane.get(index))
            .copied()
            .unwrap_or(0),
        state
            .get(2)
            .and_then(|lane| lane.get(index))
            .copied()
            .unwrap_or(0),
        state
            .get(3)
            .and_then(|lane| lane.get(index))
            .copied()
            .unwrap_or(0),
    ];
    // SAFETY: `words` is 16 readable bytes.
    unsafe { vld1q_u32(words.as_ptr()) }
}

/// Scatters one SHA-256 state word back to the four lanes.
#[target_feature(enable = "neon")]
fn store32(state: &mut [[u32; 8]; LANES], index: usize, value: uint32x4_t) {
    let mut words = [0_u32; LANES];
    // SAFETY: `words` is 16 writable bytes.
    unsafe { vst1q_u32(words.as_mut_ptr(), value) };
    for (lane, word) in words.iter().enumerate() {
        if let Some(slot) = state.get_mut(lane).and_then(|lane| lane.get_mut(index)) {
            *slot = *word;
        }
    }
}

/// Compresses four SHA-256 blocks into four chaining values.
///
/// # Safety
///
/// Both arrays are fully initialized with their lengths fixed by the type.
/// NEON is mandatory on aarch64.
#[target_feature(enable = "neon")]
pub(super) unsafe fn sha256_compress4(state: &mut [[u32; 8]; LANES], blocks: &[[u8; 64]; LANES]) {
    let zero = vdupq_n_u32(0);
    let mut a = state32(state, 0);
    let mut b = state32(state, 1);
    let mut c = state32(state, 2);
    let mut d = state32(state, 3);
    let mut e = state32(state, 4);
    let mut f = state32(state, 5);
    let mut g = state32(state, 6);
    let mut h = state32(state, 7);
    let initial = [a, b, c, d, e, f, g, h];
    let mut schedule = [zero; 16];
    for round in 0..64 {
        let index = round & 15;
        let mut w = schedule.get(index).copied().unwrap_or(zero);
        if round < 16 {
            w = message32(blocks, round);
        } else {
            let w15 = schedule
                .get(index.wrapping_add(1) & 15)
                .copied()
                .unwrap_or(zero);
            let w2 = schedule
                .get(index.wrapping_sub(2) & 15)
                .copied()
                .unwrap_or(zero);
            let w7 = schedule
                .get(index.wrapping_sub(7) & 15)
                .copied()
                .unwrap_or(zero);
            let s0 = xor32(
                xor32(rotr32!(w15, 7), rotr32!(w15, 18)),
                vshrq_n_u32::<3>(w15),
            );
            let s1 = xor32(
                xor32(rotr32!(w2, 17), rotr32!(w2, 19)),
                vshrq_n_u32::<10>(w2),
            );
            w = add32(add32(add32(w, s0), w7), s1);
        }
        if let Some(slot) = schedule.get_mut(index) {
            *slot = w;
        }
        let s1 = xor32(xor32(rotr32!(e, 6), rotr32!(e, 11)), rotr32!(e, 25));
        let choose = xor32(and32(e, f), vbicq_u32(g, e));
        let constant = K256.get(round).copied().unwrap_or(0);
        let t1 = add32(add32(add32(add32(h, s1), choose), vdupq_n_u32(constant)), w);
        let s0 = xor32(xor32(rotr32!(a, 2), rotr32!(a, 13)), rotr32!(a, 22));
        let majority = xor32(xor32(and32(a, b), and32(a, c)), and32(b, c));
        let t2 = add32(s0, majority);
        h = g;
        g = f;
        f = e;
        e = add32(d, t1);
        d = c;
        c = b;
        b = a;
        a = add32(t1, t2);
    }
    for (index, value) in [a, b, c, d, e, f, g, h].iter().enumerate() {
        let previous = initial.get(index).copied().unwrap_or(zero);
        store32(state, index, add32(*value, previous));
    }
}

/// Gathers one 64-bit message word from each of two blocks.
#[target_feature(enable = "neon")]
fn message64(blocks: &[[u8; 128]; 2], index: usize) -> uint64x2_t {
    let words = [
        blocks
            .first()
            .and_then(|block| block.as_chunks::<8>().0.get(index))
            .map(|chunk| u64::from_be_bytes(*chunk))
            .unwrap_or(0),
        blocks
            .get(1)
            .and_then(|block| block.as_chunks::<8>().0.get(index))
            .map(|chunk| u64::from_be_bytes(*chunk))
            .unwrap_or(0),
    ];
    // SAFETY: `words` is 16 readable bytes.
    unsafe { vld1q_u64(words.as_ptr()) }
}

/// Compresses two SHA-512 blocks into two chaining values.
///
/// # Safety
///
/// Both arrays are fully initialized with their lengths fixed by the type.
/// NEON is mandatory on aarch64.
#[target_feature(enable = "neon")]
unsafe fn sha512_compress2(state: &mut [[u64; 8]; 2], blocks: &[[u8; 128]; 2]) {
    let zero = vdupq_n_u64(0);
    let gather = |index: usize| {
        let words = [
            state
                .first()
                .and_then(|lane| lane.get(index))
                .copied()
                .unwrap_or(0),
            state
                .get(1)
                .and_then(|lane| lane.get(index))
                .copied()
                .unwrap_or(0),
        ];
        // SAFETY: `words` is 16 readable bytes.
        unsafe { vld1q_u64(words.as_ptr()) }
    };
    let mut a = gather(0);
    let mut b = gather(1);
    let mut c = gather(2);
    let mut d = gather(3);
    let mut e = gather(4);
    let mut f = gather(5);
    let mut g = gather(6);
    let mut h = gather(7);
    let initial = [a, b, c, d, e, f, g, h];
    let mut schedule = [zero; 16];
    for round in 0..80 {
        let index = round & 15;
        let mut w = schedule.get(index).copied().unwrap_or(zero);
        if round < 16 {
            w = message64(blocks, round);
        } else {
            let w15 = schedule
                .get(index.wrapping_add(1) & 15)
                .copied()
                .unwrap_or(zero);
            let w2 = schedule
                .get(index.wrapping_sub(2) & 15)
                .copied()
                .unwrap_or(zero);
            let w7 = schedule
                .get(index.wrapping_sub(7) & 15)
                .copied()
                .unwrap_or(zero);
            let s0 = xor64(
                xor64(rotr64!(w15, 1), rotr64!(w15, 8)),
                vshrq_n_u64::<7>(w15),
            );
            let s1 = xor64(
                xor64(rotr64!(w2, 19), rotr64!(w2, 61)),
                vshrq_n_u64::<6>(w2),
            );
            w = add64(add64(add64(w, s0), w7), s1);
        }
        if let Some(slot) = schedule.get_mut(index) {
            *slot = w;
        }
        let s1 = xor64(xor64(rotr64!(e, 14), rotr64!(e, 18)), rotr64!(e, 41));
        let choose = xor64(and64(e, f), vbicq_u64(g, e));
        let constant = K512.get(round).copied().unwrap_or(0);
        let t1 = add64(add64(add64(add64(h, s1), choose), vdupq_n_u64(constant)), w);
        let s0 = xor64(xor64(rotr64!(a, 28), rotr64!(a, 34)), rotr64!(a, 39));
        let majority = xor64(xor64(and64(a, b), and64(a, c)), and64(b, c));
        let t2 = add64(s0, majority);
        h = g;
        g = f;
        f = e;
        e = add64(d, t1);
        d = c;
        c = b;
        b = a;
        a = add64(t1, t2);
    }
    let mut words = [0_u64; 2];
    for (index, value) in [a, b, c, d, e, f, g, h].iter().enumerate() {
        let previous = initial.get(index).copied().unwrap_or(zero);
        let result = add64(*value, previous);
        // SAFETY: `words` is 16 writable bytes.
        unsafe { core::arch::aarch64::vst1q_u64(words.as_mut_ptr(), result) };
        for (lane, word) in words.iter().enumerate() {
            if let Some(slot) = state.get_mut(lane).and_then(|lane| lane.get_mut(index)) {
                *slot = *word;
            }
        }
    }
}

/// Compresses four SHA-512 blocks into four chaining values.
///
/// # Safety
///
/// Both arrays are fully initialized with their lengths fixed by the type.
/// NEON is mandatory on aarch64.
#[target_feature(enable = "neon")]
pub(super) unsafe fn sha512_compress4(state: &mut [[u64; 8]; LANES], blocks: &[[u8; 128]; LANES]) {
    let [s0, s1, s2, s3] = *state;
    let [b0, b1, b2, b3] = *blocks;
    let mut low_state = [s0, s1];
    let mut high_state = [s2, s3];
    // SAFETY: each pair is fully initialized and NEON is mandatory on aarch64.
    unsafe { sha512_compress2(&mut low_state, &[b0, b1]) };
    // SAFETY: each pair is fully initialized and NEON is mandatory on aarch64.
    unsafe { sha512_compress2(&mut high_state, &[b2, b3]) };
    let [l0, l1] = low_state;
    let [h0, h1] = high_state;
    *state = [l0, l1, h0, h1];
}
