//! ML-KEM (FIPS 203) bounded scalar kernel.
//!
//! This module is the portable reference kernel shared by the ML-KEM
//! implementation and future SIMD backends. It is allocation-free and
//! panic-free: every index is checked or derived from fixed chunk iterators,
//! and every integer operation uses explicit wrapping arithmetic with
//! documented bounds.
//!
//! Representation: polynomial coefficients are stored as unsigned 16-bit
//! values. Canonical residues lie in `[0, q)`. Accumulator polynomials may
//! hold unreduced sums of at most five canonical residues before
//! [`reduce_poly`] is applied.

use pqcore_types::error::{Error, Result};

/// Ring dimension.
pub const N: usize = 256;
/// ML-KEM prime modulus.
pub const Q: u16 = 3329;
/// Byte length of a 12-bit encoded polynomial.
pub const POLY_BYTES: usize = 384;

/// Polynomial with [`N`] coefficients.
pub type Poly = [u16; N];

const DETAIL_BITS: u32 = 0x0401;
const DETAIL_VALUE: u32 = 0x0402;
const DETAIL_LENGTH: u32 = 0x0403;
const DETAIL_ETA: u32 = 0x0404;

// Dart `barrettReduce` constants: bias = 601 * q, multiply = ceil(2^26 / q).
const BARRETT_BIAS: i32 = 2_000_729;
const BARRETT_MULTIPLY: i32 = 20_159;
const INV128: u16 = 3303;

const ZETAS: [u16; 128] = [
    1, 1729, 2580, 3289, 2642, 630, 1897, 848, 1062, 1919, 193, 797, 2786, 3260, 569, 1746, 296,
    2447, 1339, 1476, 3046, 56, 2240, 1333, 1426, 2094, 535, 2882, 2393, 2879, 1974, 821, 289, 331,
    3253, 1756, 1197, 2304, 2277, 2055, 650, 1977, 2513, 632, 2865, 33, 1320, 1915, 2319, 1435,
    807, 452, 1438, 2868, 1534, 2402, 2647, 2617, 1481, 648, 2474, 3110, 1227, 910, 17, 2761, 583,
    2649, 1637, 723, 2288, 1100, 1409, 2662, 3281, 233, 756, 2156, 3015, 3050, 1703, 1651, 2789,
    1789, 1847, 952, 1461, 2687, 939, 2308, 2437, 2388, 733, 2337, 268, 641, 1584, 2298, 2037,
    3220, 375, 2549, 2090, 1645, 1063, 319, 2773, 757, 2099, 561, 2466, 2594, 2804, 1092, 403,
    1026, 1143, 2150, 2775, 886, 1722, 1212, 1874, 1029, 2110, 2935, 885, 2154,
];

const GAMMAS: [u16; 128] = [
    17, 3312, 2761, 568, 583, 2746, 2649, 680, 1637, 1692, 723, 2606, 2288, 1041, 1100, 2229, 1409,
    1920, 2662, 667, 3281, 48, 233, 3096, 756, 2573, 2156, 1173, 3015, 314, 3050, 279, 1703, 1626,
    1651, 1678, 2789, 540, 1789, 1540, 1847, 1482, 952, 2377, 1461, 1868, 2687, 642, 939, 2390,
    2308, 1021, 2437, 892, 2388, 941, 733, 2596, 2337, 992, 268, 3061, 641, 2688, 1584, 1745, 2298,
    1031, 2037, 1292, 3220, 109, 375, 2954, 2549, 780, 2090, 1239, 1645, 1684, 1063, 2266, 319,
    3010, 2773, 556, 757, 2572, 2099, 1230, 561, 2768, 2466, 863, 2594, 735, 2804, 525, 1092, 2237,
    403, 2926, 1026, 2303, 1143, 2186, 2150, 1179, 2775, 554, 886, 2443, 1722, 1607, 1212, 2117,
    1874, 1455, 1029, 2300, 2110, 1219, 2935, 394, 885, 2444, 2154, 1175,
];

fn q_i32() -> i32 {
    i32::from(Q)
}

fn caddq(value: i32) -> i32 {
    value.wrapping_add(q_i32() & value.wrapping_shr(31))
}

fn csubq(value: i32) -> i32 {
    let shifted = value.wrapping_sub(q_i32());
    value.wrapping_sub(q_i32() & !shifted.wrapping_shr(31))
}

/// Narrows a non-negative value below `q` without a secret-dependent branch.
///
/// A fallible conversion would compare against the type range, and that
/// comparison would be flagged by ctgrind even though the kernel guarantees
/// the value is in range. Taking the low 16 bits in little-endian order is
/// branch-free and exact for every value in `[0, 65535]`.
fn to_u16(value: i32) -> u16 {
    let [low, high, _, _] = value.to_le_bytes();
    u16::from_le_bytes([low, high])
}

/// Takes the low byte of a value without a range-check branch.
fn low_u8(value: u16) -> u8 {
    let [byte, _] = value.to_le_bytes();
    byte
}

/// Takes the low 16 bits of a value without a range-check branch.
fn low_u16(value: u32) -> u16 {
    let [low, high, _, _] = value.to_le_bytes();
    u16::from_le_bytes([low, high])
}

/// Takes the low 32 bits of a value without a range-check branch.
fn low_u32(value: u64) -> u32 {
    let [b0, b1, b2, b3, _, _, _, _] = value.to_le_bytes();
    u32::from_le_bytes([b0, b1, b2, b3])
}

/// Reduces a signed value to `[0, q)` with the bounded split-multiply Barrett
/// reduction used by the ML-KEM reference model.
///
/// Exact for inputs in `[-2_000_000, 14_776_486]`, which includes every
/// product and unreduced sum produced by the ML-KEM kernel.
pub fn barrett_reduce(value: i32) -> u16 {
    let x = value.wrapping_add(BARRETT_BIAS);
    let x_lo = x & 0x1FFF;
    let x_hi = x.wrapping_shr(13);
    let hi = x_hi.wrapping_mul(BARRETT_MULTIPLY);
    let lo = x_lo.wrapping_mul(BARRETT_MULTIPLY);
    let mid = (hi & 0x1FFF).wrapping_shl(13).wrapping_add(lo);
    let quotient = hi.wrapping_shr(13).wrapping_add(mid.wrapping_shr(26));
    let remainder = x.wrapping_sub(quotient.wrapping_mul(q_i32()));
    to_u16(csubq(caddq(remainder)))
}

/// Adds two canonical field elements.
pub fn field_add(left: u16, right: u16) -> u16 {
    to_u16(csubq(i32::from(left).wrapping_add(i32::from(right))))
}

/// Subtracts two canonical field elements.
pub fn field_sub(left: u16, right: u16) -> u16 {
    to_u16(caddq(i32::from(left).wrapping_sub(i32::from(right))))
}

/// Multiplies two ML-KEM coefficients modulo `q`.
///
/// The product must not exceed the Barrett envelope documented on
/// [`barrett_reduce`]. This holds for all uses in the kernel, including
/// leniently decoded 12-bit secret-key coefficients multiplied by a canonical
/// transform coefficient.
pub fn field_mul(left: u16, right: u16) -> u16 {
    barrett_reduce(i32::from(left).wrapping_mul(i32::from(right)))
}

/// Reduces every coefficient into `[0, q)`.
pub fn reduce_poly(poly: &mut Poly) {
    for coefficient in poly.iter_mut() {
        *coefficient = barrett_reduce(i32::from(*coefficient));
    }
}

/// Applies the forward NTT in place.
///
/// Coefficients must already lie in `[0, q)`. Output coefficients are in
/// `[0, q)`.
pub fn ntt(poly: &mut Poly) {
    let mut zetas = ZETAS.iter().skip(1);
    let mut length = 128_usize;
    while length >= 2 {
        let step = length.wrapping_mul(2);
        for block in poly.chunks_mut(step) {
            let zeta = zetas.next().copied().unwrap_or(0);
            let (even, odd) = block.split_at_mut(length);
            for (low, high) in even.iter_mut().zip(odd.iter_mut()) {
                let product = field_mul(zeta, *high);
                let current = *low;
                *high = field_sub(current, product);
                *low = field_add(current, product);
            }
        }
        length = length.wrapping_shr(1);
    }
}

/// Applies the inverse NTT and the `128^-1 mod q` scaling in place.
///
/// Coefficients must lie in `[0, q)`. Output coefficients are in `[0, q)`.
pub fn inv_ntt(poly: &mut Poly) {
    let mut zetas = ZETAS.iter().skip(1).rev();
    let mut length = 2_usize;
    while length <= 128 {
        let step = length.wrapping_mul(2);
        for block in poly.chunks_mut(step) {
            let zeta = zetas.next().copied().unwrap_or(0);
            let (even, odd) = block.split_at_mut(length);
            for (low, high) in even.iter_mut().zip(odd.iter_mut()) {
                let current = *low;
                let other = *high;
                *low = field_add(current, other);
                *high = field_mul(zeta, field_sub(other, current));
            }
        }
        length = length.wrapping_mul(2);
    }
    for coefficient in poly.iter_mut() {
        *coefficient = field_mul(*coefficient, INV128);
    }
}

/// Adds `left * right` in the NTT domain into `accumulator` without
/// reduction.
///
/// Each product coefficient is canonical; the caller must keep accumulated
/// sums below `65536` (at most five canonical residues are used by ML-KEM).
pub fn base_mul_add(accumulator: &mut Poly, left: &Poly, right: &Poly) {
    let left_pairs = left.as_chunks::<2>().0;
    let right_pairs = right.as_chunks::<2>().0;
    let output_pairs = accumulator.as_chunks_mut::<2>().0;
    for (((left_pair, right_pair), &gamma), output_pair) in left_pairs
        .iter()
        .zip(right_pairs.iter())
        .zip(GAMMAS.iter())
        .zip(output_pairs.iter_mut())
    {
        let [a0, a1] = *left_pair;
        let [b0, b1] = *right_pair;
        let first = field_add(field_mul(a0, b0), field_mul(field_mul(a1, b1), gamma));
        let second = field_add(field_mul(a0, b1), field_mul(a1, b0));
        let [slot0, slot1] = output_pair;
        *slot0 = slot0.wrapping_add(first);
        *slot1 = slot1.wrapping_add(second);
    }
}

/// Computes `left * right` in the NTT domain, reducing each pair.
pub fn base_mul(left: &Poly, right: &Poly) -> Poly {
    let mut output = [0_u16; N];
    base_mul_add(&mut output, left, right);
    output
}

fn validate_bits(bits: u32) -> Result<()> {
    if !(1..=11).contains(&bits) {
        return Err(Error::invalid_argument(DETAIL_BITS));
    }
    Ok(())
}

fn compress_bounded(value: u16, bits: u32) -> u16 {
    let numerator = u32::from(value).wrapping_shl(bits).wrapping_add(1664);
    let high = numerator.wrapping_shr(12).wrapping_mul(5040);
    let low = (numerator & 0xFFF).wrapping_mul(5040).wrapping_shr(12);
    let estimate = high.wrapping_add(low).wrapping_shr(12);
    let remainder = numerator.wrapping_sub(estimate.wrapping_mul(u32::from(Q)));
    let adjusted = estimate.wrapping_sub(remainder.wrapping_shr(31) & 1);
    let mask = 1_u32.wrapping_shl(bits).wrapping_sub(1);
    // `adjusted & mask` is below `2^bits <= 2048`, so the narrowing is exact;
    // taking the low bits avoids a compiler range-check branch on the value.
    low_u16(adjusted & mask)
}

fn decompress_bounded(value: u16, bits: u32) -> u16 {
    let dividend = u32::from(value).wrapping_mul(u32::from(Q));
    let rounding = 1_u32.wrapping_shl(bits.wrapping_sub(1));
    let rounded = dividend.wrapping_add(rounding).wrapping_shr(bits);
    // `value < 2^bits` and `bits <= 11` bound `rounded` below `q < 2^16`, so
    // the narrowing is exact; taking the low bits avoids a range-check branch
    // on the value.
    low_u16(rounded)
}

/// Compresses a canonical coefficient to `bits` bits.
///
/// # Errors
///
/// Rejects `bits` outside `1..=11` and coefficients at or above `q`.
pub fn compress(value: u16, bits: u32) -> Result<u16> {
    validate_bits(bits)?;
    if value >= Q {
        return Err(Error::out_of_range(DETAIL_VALUE));
    }
    Ok(compress_bounded(value, bits))
}

/// Decompresses a `bits`-bit value to a canonical coefficient.
///
/// # Errors
///
/// Rejects `bits` outside `1..=11` and values at or above `2^bits`.
pub fn decompress(value: u16, bits: u32) -> Result<u16> {
    validate_bits(bits)?;
    let limit = 1_u32.wrapping_shl(bits);
    if u32::from(value) >= limit {
        return Err(Error::out_of_range(DETAIL_VALUE));
    }
    Ok(decompress_bounded(value, bits))
}

fn compressed_length(bits: u32) -> Result<usize> {
    validate_bits(bits)?;
    usize::try_from(bits)
        .map_err(|_| Error::overflow(DETAIL_LENGTH))
        .map(|width| width.wrapping_mul(32))
}

/// Applies `Compress_bits`, `ByteEncode_bits` to one polynomial.
///
/// # Errors
///
/// Rejects unsupported `bits`, a wrong output length, and coefficients at or
/// above `q`.
pub fn encode_compressed(poly: &Poly, bits: u32, out: &mut [u8]) -> Result<()> {
    let expected = compressed_length(bits)?;
    if out.len() != expected {
        return Err(Error::invalid_length(DETAIL_LENGTH));
    }
    for coefficient in poly.iter() {
        if *coefficient >= Q {
            return Err(Error::out_of_range(DETAIL_VALUE));
        }
    }
    encode_compressed_unchecked(poly, bits, out)
}

/// Applies `Compress_bits`, `ByteEncode_bits` without the modulus check.
///
/// This entry point is for secret polynomials whose coefficients are already
/// canonical by construction. The modulus check would branch on secret data,
/// so it lives only in [`encode_compressed`], which is for public or
/// untrusted input.
///
/// # Errors
///
/// Rejects unsupported `bits` and a wrong output length.
pub fn encode_compressed_unchecked(poly: &Poly, bits: u32, out: &mut [u8]) -> Result<()> {
    let expected = compressed_length(bits)?;
    if out.len() != expected {
        return Err(Error::invalid_length(DETAIL_LENGTH));
    }
    let mut accumulator = 0_u64;
    let mut available = 0_u32;
    let mut written = 0_usize;
    for coefficient in poly.iter() {
        let encoded = u64::from(compress_bounded(*coefficient, bits));
        accumulator |= encoded.wrapping_shl(available);
        available = available.wrapping_add(bits);
        while available >= 8 {
            let byte = low_u8(low_u16(low_u32(accumulator)));
            let slot = out.get_mut(written).ok_or(Error::internal(DETAIL_LENGTH))?;
            *slot = byte;
            written = written.wrapping_add(1);
            accumulator = accumulator.wrapping_shr(8);
            available = available.wrapping_sub(8);
        }
    }
    if available != 0 || written != out.len() {
        return Err(Error::internal(DETAIL_LENGTH));
    }
    Ok(())
}

/// Applies `ByteDecode_bits`, `Decompress_bits` to one polynomial.
///
/// # Errors
///
/// Rejects unsupported `bits` and a wrong input length.
pub fn decode_compressed(input: &[u8], bits: u32, poly: &mut Poly) -> Result<()> {
    let expected = compressed_length(bits)?;
    if input.len() != expected {
        return Err(Error::invalid_length(DETAIL_LENGTH));
    }
    let mask = 1_u32.wrapping_shl(bits).wrapping_sub(1);
    let mut accumulator = 0_u32;
    let mut available = 0_u32;
    let mut read = 0_usize;
    for coefficient in poly.iter_mut() {
        while available < bits {
            let byte = *input.get(read).ok_or(Error::internal(DETAIL_LENGTH))?;
            read = read.wrapping_add(1);
            accumulator |= u32::from(byte).wrapping_shl(available);
            available = available.wrapping_add(8);
        }
        let encoded = accumulator & mask;
        accumulator = accumulator.wrapping_shr(bits);
        available = available.wrapping_sub(bits);
        *coefficient = decompress_bounded(low_u16(encoded), bits);
    }
    Ok(())
}

/// Encodes one polynomial with `ByteEncode_12`, masking each coefficient to
/// 12 bits.
///
/// # Errors
///
/// Rejects an output slice whose length is not [`POLY_BYTES`].
pub fn encode_poly_12(poly: &Poly, out: &mut [u8]) -> Result<()> {
    if out.len() != POLY_BYTES {
        return Err(Error::invalid_length(DETAIL_LENGTH));
    }
    let coeff_pairs = poly.as_chunks::<2>().0;
    let byte_triples = out.as_chunks_mut::<3>().0;
    for (coeffs, bytes) in coeff_pairs.iter().zip(byte_triples.iter_mut()) {
        let [c0, c1] = *coeffs;
        let c0 = c0 & 0x0FFF;
        let c1 = c1 & 0x0FFF;
        let [b0, b1, b2] = bytes;
        *b0 = low_u8(c0 & 0xFF);
        *b1 = low_u8((c0.wrapping_shr(8)) & 0x0F) | low_u8((c1 & 0x0F).wrapping_shl(4));
        *b2 = low_u8(c1.wrapping_shr(4));
    }
    Ok(())
}

fn decode_poly_12(input: &[u8], poly: &mut Poly, strict: bool) -> Result<()> {
    if input.len() != POLY_BYTES {
        return Err(Error::invalid_length(DETAIL_LENGTH));
    }
    let byte_triples = input.as_chunks::<3>().0;
    let coeff_pairs = poly.as_chunks_mut::<2>().0;
    for (bytes, coeffs) in byte_triples.iter().zip(coeff_pairs.iter_mut()) {
        let [b0, b1, b2] = *bytes;
        let c0 = u16::from(b0) | u16::from(b1 & 0x0F).wrapping_shl(8);
        let c1 = u16::from(b1.wrapping_shr(4)) | u16::from(b2).wrapping_shl(4);
        if strict && (c0 >= Q || c1 >= Q) {
            return Err(Error::out_of_range(DETAIL_VALUE));
        }
        let [p0, p1] = coeffs;
        *p0 = c0;
        *p1 = c1;
    }
    Ok(())
}

/// Decodes `ByteDecode_12` and rejects coefficients at or above `q`.
///
/// # Errors
///
/// Rejects wrong lengths and non-canonical coefficients.
pub fn decode_poly_12_strict(input: &[u8], poly: &mut Poly) -> Result<()> {
    decode_poly_12(input, poly, true)
}

/// Decodes `ByteDecode_12` without a modulus check, matching the secret-key
/// decoding step of the reference model.
///
/// # Errors
///
/// Rejects a wrong length.
pub fn decode_poly_12_lenient(input: &[u8], poly: &mut Poly) -> Result<()> {
    decode_poly_12(input, poly, false)
}

/// Reduces `left - right` into `[0, q)` for small counts, branch-free.
fn canonical_small_difference(left: u32, right: u32) -> u16 {
    let difference = left.wrapping_sub(right);
    let adjusted = difference.wrapping_add(u32::from(Q).wrapping_mul(difference.wrapping_shr(31)));
    low_u16(adjusted)
}

fn cbd_eta2_coefficient(nibble: u32) -> u16 {
    let low = (nibble & 1).wrapping_add(nibble.wrapping_shr(1) & 1);
    let high = (nibble.wrapping_shr(2) & 1).wrapping_add(nibble.wrapping_shr(3) & 1);
    canonical_small_difference(low, high)
}

fn cbd_eta3_coefficient(bits: u32, shift: u32) -> u16 {
    let chunk = bits.wrapping_shr(shift) & 0x3F;
    let low = (chunk & 1)
        .wrapping_add(chunk.wrapping_shr(1) & 1)
        .wrapping_add(chunk.wrapping_shr(2) & 1);
    let high = (chunk.wrapping_shr(3) & 1)
        .wrapping_add(chunk.wrapping_shr(4) & 1)
        .wrapping_add(chunk.wrapping_shr(5) & 1);
    canonical_small_difference(low, high)
}

fn sample_cbd_eta2(bytes: &[u8], poly: &mut Poly) -> Result<()> {
    if bytes.len() != 128 {
        return Err(Error::invalid_length(DETAIL_LENGTH));
    }
    for (byte, pair) in bytes.iter().zip(poly.as_chunks_mut::<2>().0.iter_mut()) {
        let [low, high] = pair;
        *low = cbd_eta2_coefficient(u32::from(byte & 0x0F));
        *high = cbd_eta2_coefficient(u32::from(byte.wrapping_shr(4)));
    }
    Ok(())
}

fn sample_cbd_eta3(bytes: &[u8], poly: &mut Poly) -> Result<()> {
    if bytes.len() != 192 {
        return Err(Error::invalid_length(DETAIL_LENGTH));
    }
    for (triple, quad) in bytes
        .as_chunks::<3>()
        .0
        .iter()
        .zip(poly.as_chunks_mut::<4>().0.iter_mut())
    {
        let [b0, b1, b2] = *triple;
        let bits = u32::from(b0) | u32::from(b1).wrapping_shl(8) | u32::from(b2).wrapping_shl(16);
        let [c0, c1, c2, c3] = quad;
        *c0 = cbd_eta3_coefficient(bits, 0);
        *c1 = cbd_eta3_coefficient(bits, 6);
        *c2 = cbd_eta3_coefficient(bits, 12);
        *c3 = cbd_eta3_coefficient(bits, 18);
    }
    Ok(())
}

/// Samples a centered binomial polynomial from PRF bytes.
///
/// `eta` must be 2 or 3, and `bytes.len()` must be `64 * eta`.
///
/// # Errors
///
/// Rejects unsupported `eta` and wrong lengths.
pub fn sample_cbd(bytes: &[u8], eta: u32, poly: &mut Poly) -> Result<()> {
    match eta {
        2 => sample_cbd_eta2(bytes, poly),
        3 => sample_cbd_eta3(bytes, poly),
        _ => Err(Error::invalid_argument(DETAIL_ETA)),
    }
}
