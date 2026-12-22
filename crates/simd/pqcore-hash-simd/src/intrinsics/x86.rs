//! x86_64 AVX2 four-way SHA-256 and SHA-512 compression kernels.
//!
//! Four independent chaining values are transposed into one YMM vector per
//! state word, and the message schedule is kept as sixteen YMM vectors (one
//! per rolling window slot). Every round is then pure element-wise vector
//! arithmetic, so one instruction sequence advances four messages.

use core::arch::x86_64::{
    __cpuid, __cpuid_count, __m256i, _mm256_add_epi32, _mm256_add_epi64, _mm256_and_si256,
    _mm256_andnot_si256, _mm256_or_si256, _mm256_set1_epi32, _mm256_set1_epi64x, _mm256_setr_epi32,
    _mm256_setr_epi64x, _mm256_setzero_si256, _mm256_slli_epi32, _mm256_slli_epi64,
    _mm256_srli_epi32, _mm256_srli_epi64, _mm256_storeu_si256, _mm256_xor_si256, _xgetbv,
};
use core::sync::atomic::{AtomicU8, Ordering};

use pqcore_hash::multibuffer::LANES;
use pqcore_hash::sha2::{K256, K512};

/// Cached AVX2 support: 0 unknown, 1 supported, 2 unsupported.
static AVX2: AtomicU8 = AtomicU8::new(0);

/// Reads the extended control register 0.
///
/// # Safety
///
/// The CPU must have `XSAVE`/`OSXSAVE` enabled and the OS must have enabled
/// the XMM/YMM state, otherwise the `XGETBV` instruction faults. Callers check
/// CPUID leaf 1 first.
#[target_feature(enable = "xsave")]
unsafe fn read_xcr0() -> u64 {
    // SAFETY: the caller guarantees OSXSAVE is set, so XGETBV is available.
    unsafe { _xgetbv(0) }
}

/// Returns whether the CPU and operating system support AVX2.
///
/// The CPUID/XGETBV probe is cached because kernels query support once per
/// batched call and CPUID is a serializing instruction.
pub(super) fn avx2_supported() -> bool {
    match AVX2.load(Ordering::Relaxed) {
        1 => true,
        2 => false,
        _ => {
            let supported = detect_avx2();
            AVX2.store(if supported { 1 } else { 2 }, Ordering::Relaxed);
            supported
        }
    }
}

fn detect_avx2() -> bool {
    // SAFETY: CPUID is available on every x86_64 CPU, and XGETBV is executed
    // only after CPUID reports OSXSAVE.
    unsafe {
        let leaf1 = __cpuid(1);
        if leaf1.ecx & (1 << 27) == 0 || leaf1.ecx & (1 << 28) == 0 {
            return false;
        }
        if read_xcr0() & 0x6 != 0x6 {
            return false;
        }
        let leaf7 = __cpuid_count(7, 0);
        leaf7.ebx & (1 << 5) != 0
    }
}

/// Rotates each 32-bit lane right by a compile-time amount.
macro_rules! rotr32 {
    ($value:expr, $amount:literal) => {
        _mm256_or_si256(
            _mm256_srli_epi32($value, $amount),
            _mm256_slli_epi32($value, 32 - $amount),
        )
    };
}

/// Rotates each 64-bit lane right by a compile-time amount.
macro_rules! rotr64 {
    ($value:expr, $amount:literal) => {
        _mm256_or_si256(
            _mm256_srli_epi64($value, $amount),
            _mm256_slli_epi64($value, 64 - $amount),
        )
    };
}

#[target_feature(enable = "avx2")]
fn xor(first: __m256i, second: __m256i) -> __m256i {
    _mm256_xor_si256(first, second)
}

#[target_feature(enable = "avx2")]
fn and(first: __m256i, second: __m256i) -> __m256i {
    _mm256_and_si256(first, second)
}

#[target_feature(enable = "avx2")]
fn andnot(first: __m256i, second: __m256i) -> __m256i {
    _mm256_andnot_si256(first, second)
}

#[target_feature(enable = "avx2")]
fn add32(first: __m256i, second: __m256i) -> __m256i {
    _mm256_add_epi32(first, second)
}

#[target_feature(enable = "avx2")]
fn add64(first: __m256i, second: __m256i) -> __m256i {
    _mm256_add_epi64(first, second)
}

/// Gathers one 32-bit message word from each of the four blocks.
#[target_feature(enable = "avx2")]
fn message32(blocks: &[[u8; 64]; LANES], index: usize) -> __m256i {
    let mut values = [0_i32; LANES];
    for (slot, block) in values.iter_mut().zip(blocks.iter()) {
        let chunk = block
            .as_chunks::<4>()
            .0
            .get(index)
            .copied()
            .unwrap_or([0; 4]);
        *slot = i32::from_ne_bytes(u32::from_be_bytes(chunk).to_ne_bytes());
    }
    let [w0, w1, w2, w3] = values;
    _mm256_setr_epi32(w0, w1, w2, w3, 0, 0, 0, 0)
}

/// Gathers one 64-bit message word from each of the four blocks.
#[target_feature(enable = "avx2")]
fn message64(blocks: &[[u8; 128]; LANES], index: usize) -> __m256i {
    let mut values = [0_i64; LANES];
    for (slot, block) in values.iter_mut().zip(blocks.iter()) {
        let chunk = block
            .as_chunks::<8>()
            .0
            .get(index)
            .copied()
            .unwrap_or([0; 8]);
        *slot = i64::from_ne_bytes(u64::from_be_bytes(chunk).to_ne_bytes());
    }
    let [w0, w1, w2, w3] = values;
    _mm256_setr_epi64x(w0, w1, w2, w3)
}

/// Gathers one SHA-256 state word from each of the four lanes.
#[target_feature(enable = "avx2")]
fn state32(state: &[[u32; 8]; LANES], index: usize) -> __m256i {
    let [s0, s1, s2, s3] = *state;
    let value =
        |words: &[u32; 8]| i32::from_ne_bytes(words.get(index).copied().unwrap_or(0).to_ne_bytes());
    _mm256_setr_epi32(value(&s0), value(&s1), value(&s2), value(&s3), 0, 0, 0, 0)
}

/// Gathers one SHA-512 state word from each of the four lanes.
#[target_feature(enable = "avx2")]
fn state64(state: &[[u64; 8]; LANES], index: usize) -> __m256i {
    let [s0, s1, s2, s3] = *state;
    let value =
        |words: &[u64; 8]| i64::from_ne_bytes(words.get(index).copied().unwrap_or(0).to_ne_bytes());
    _mm256_setr_epi64x(value(&s0), value(&s1), value(&s2), value(&s3))
}

/// Scatters one SHA-256 state word back to the four lanes.
#[target_feature(enable = "avx2")]
fn store32(state: &mut [[u32; 8]; LANES], index: usize, value: __m256i) {
    let mut values = [0_u32; 8];
    // SAFETY: `values` is 32 writable bytes and `_mm256_storeu_si256` has no
    // alignment requirement.
    unsafe { _mm256_storeu_si256(values.as_mut_ptr().cast(), value) };
    for (lane, word) in values.get(..LANES).unwrap_or(&[]).iter().enumerate() {
        if let Some(slot) = state.get_mut(lane).and_then(|words| words.get_mut(index)) {
            *slot = *word;
        }
    }
}

/// Scatters one SHA-512 state word back to the four lanes.
#[target_feature(enable = "avx2")]
fn store64(state: &mut [[u64; 8]; LANES], index: usize, value: __m256i) {
    let mut values = [0_u64; 8];
    // SAFETY: `values` is 64 writable bytes and `_mm256_storeu_si256` has no
    // alignment requirement.
    unsafe { _mm256_storeu_si256(values.as_mut_ptr().cast(), value) };
    for (lane, word) in values.get(..LANES).unwrap_or(&[]).iter().enumerate() {
        if let Some(slot) = state.get_mut(lane).and_then(|words| words.get_mut(index)) {
            *slot = *word;
        }
    }
}

/// Produces the next SHA-256 message-schedule word for a round.
#[target_feature(enable = "avx2")]
fn next_word32(schedule: &mut [__m256i; 16], blocks: &[[u8; 64]; LANES], round: usize) -> __m256i {
    let zero = _mm256_setzero_si256();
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
        let s0 = xor(
            xor(rotr32!(w15, 7), rotr32!(w15, 18)),
            _mm256_srli_epi32(w15, 3),
        );
        let s1 = xor(
            xor(rotr32!(w2, 17), rotr32!(w2, 19)),
            _mm256_srli_epi32(w2, 10),
        );
        w = add32(add32(add32(w, s0), w7), s1);
    }
    if let Some(slot) = schedule.get_mut(index) {
        *slot = w;
    }
    w
}

/// Produces the next SHA-512 message-schedule word for a round.
#[target_feature(enable = "avx2")]
fn next_word64(schedule: &mut [__m256i; 16], blocks: &[[u8; 128]; LANES], round: usize) -> __m256i {
    let zero = _mm256_setzero_si256();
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
        let s0 = xor(
            xor(rotr64!(w15, 1), rotr64!(w15, 8)),
            _mm256_srli_epi64(w15, 7),
        );
        let s1 = xor(
            xor(rotr64!(w2, 19), rotr64!(w2, 61)),
            _mm256_srli_epi64(w2, 6),
        );
        w = add64(add64(add64(w, s0), w7), s1);
    }
    if let Some(slot) = schedule.get_mut(index) {
        *slot = w;
    }
    w
}

/// Compresses four SHA-256 blocks into four chaining values.
///
/// # Safety
///
/// The CPU and OS must support AVX2 (see [`avx2_supported`]); both arrays are
/// fully initialized with their lengths fixed by the type.
#[target_feature(enable = "avx2")]
pub(super) unsafe fn sha256_compress4(state: &mut [[u32; 8]; LANES], blocks: &[[u8; 64]; LANES]) {
    let zero = _mm256_setzero_si256();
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
        let w = next_word32(&mut schedule, blocks, round);
        let s1 = xor(xor(rotr32!(e, 6), rotr32!(e, 11)), rotr32!(e, 25));
        let choose = xor(and(e, f), andnot(e, g));
        let constant = K256.get(round).copied().unwrap_or(0);
        let t1 = add32(
            add32(
                add32(add32(h, s1), choose),
                _mm256_set1_epi32(i32::from_ne_bytes(constant.to_ne_bytes())),
            ),
            w,
        );
        let s0 = xor(xor(rotr32!(a, 2), rotr32!(a, 13)), rotr32!(a, 22));
        let majority = xor(xor(and(a, b), and(a, c)), and(b, c));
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

/// Compresses four SHA-512 blocks into four chaining values.
///
/// # Safety
///
/// The CPU and OS must support AVX2 (see [`avx2_supported`]); both arrays are
/// fully initialized with their lengths fixed by the type.
#[target_feature(enable = "avx2")]
pub(super) unsafe fn sha512_compress4(state: &mut [[u64; 8]; LANES], blocks: &[[u8; 128]; LANES]) {
    let zero = _mm256_setzero_si256();
    let mut a = state64(state, 0);
    let mut b = state64(state, 1);
    let mut c = state64(state, 2);
    let mut d = state64(state, 3);
    let mut e = state64(state, 4);
    let mut f = state64(state, 5);
    let mut g = state64(state, 6);
    let mut h = state64(state, 7);
    let initial = [a, b, c, d, e, f, g, h];
    let mut schedule = [zero; 16];
    for round in 0..80 {
        let w = next_word64(&mut schedule, blocks, round);
        let s1 = xor(xor(rotr64!(e, 14), rotr64!(e, 18)), rotr64!(e, 41));
        let choose = xor(and(e, f), andnot(e, g));
        let constant = K512.get(round).copied().unwrap_or(0);
        let t1 = add64(
            add64(
                add64(add64(h, s1), choose),
                _mm256_set1_epi64x(i64::from_ne_bytes(constant.to_ne_bytes())),
            ),
            w,
        );
        let s0 = xor(xor(rotr64!(a, 28), rotr64!(a, 34)), rotr64!(a, 39));
        let majority = xor(xor(and(a, b), and(a, c)), and(b, c));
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
    for (index, value) in [a, b, c, d, e, f, g, h].iter().enumerate() {
        let previous = initial.get(index).copied().unwrap_or(zero);
        store64(state, index, add64(*value, previous));
    }
}
