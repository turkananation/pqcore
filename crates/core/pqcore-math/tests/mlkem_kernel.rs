//! Black-box tests for the ML-KEM scalar kernel in `pqcore-math`.

use pqcore_math::mlkem::{
    N, POLY_BYTES, Poly, Q, barrett_reduce, base_mul, base_mul_add, compress, decode_compressed,
    decode_poly_12_lenient, decode_poly_12_strict, decompress, encode_compressed, encode_poly_12,
    field_add, field_mul, field_sub, inv_ntt, ntt, reduce_poly, sample_cbd,
};
use pqcore_types::Result;

fn canonical(value: i32) -> u16 {
    u16::try_from(value.rem_euclid(i32::from(Q))).unwrap_or_default()
}

// REQ: PQC-ALG-001
#[test]
fn barrett_reduction_matches_modulo_on_the_supported_envelope() {
    // The full 16,000,001-value envelope runs on normal targets. Under Miri
    // the stride keeps a dense sample plus both endpoints and the modulus
    // boundaries so the test still runs without an exclusion.
    let step = if cfg!(miri) { 16_381 } else { 1 };
    for value in (-2_000_000_i32..=14_000_000_i32).step_by(step) {
        assert_eq!(barrett_reduce(value), canonical(value), "value {value}");
    }
    for value in [-2_000_000_i32, -1, 0, 1, 2_329, 33_277, 14_000_000] {
        assert_eq!(barrett_reduce(value), canonical(value), "value {value}");
    }
}

// REQ: PQC-ALG-001
#[test]
fn field_operations_match_modular_arithmetic() {
    let samples = [0_u16, 1, 2, 17, 1664, 1665, 3327, 3328];
    for left in samples {
        for right in samples {
            let sum = u32::from(left).wrapping_add(u32::from(right));
            assert_eq!(
                field_add(left, right),
                u16::try_from(sum.wrapping_rem(u32::from(Q))).unwrap_or_default()
            );
            let difference = i32::from(left).wrapping_sub(i32::from(right));
            assert_eq!(field_sub(left, right), canonical(difference));
        }
    }
    for left in [0_u16, 1, 17, 1664, 3328, 4095] {
        for right in samples {
            let product = u64::from(left).wrapping_mul(u64::from(right));
            assert_eq!(
                field_mul(left, right),
                u16::try_from(product.wrapping_rem(u64::from(Q))).unwrap_or_default()
            );
        }
    }
}

fn pseudo_poly(seed: u32) -> Poly {
    let mut state = seed;
    let mut poly = [0_u16; N];
    for slot in poly.iter_mut() {
        state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        *slot =
            u16::try_from(state.checked_rem(u32::from(Q)).unwrap_or_default()).unwrap_or_default();
    }
    poly
}

// REQ: PQC-ALG-001
#[test]
fn ntt_and_inv_ntt_roundtrip() {
    let original = pseudo_poly(7);
    let mut transformed = original;
    ntt(&mut transformed);
    assert_ne!(transformed, original);
    inv_ntt(&mut transformed);
    assert_eq!(transformed, original);
}

fn negacyclic(left: &Poly, right: &Poly) -> Poly {
    let mut output = [0_u16; N];
    let modulus = u64::from(Q);
    for (i, &a) in left.iter().enumerate() {
        for (j, &b) in right.iter().enumerate() {
            let index = i.wrapping_add(j);
            let product = u64::from(a)
                .wrapping_mul(u64::from(b))
                .checked_rem(modulus)
                .unwrap_or_default();
            let (slot_index, term) = if index < N {
                (index, product)
            } else {
                let negated = if product == 0 {
                    0
                } else {
                    modulus.wrapping_sub(product)
                };
                (index.wrapping_sub(N), negated)
            };
            if let Some(slot) = output.get_mut(slot_index) {
                *slot = u16::try_from(
                    u64::from(*slot)
                        .wrapping_add(term)
                        .checked_rem(modulus)
                        .unwrap_or_default(),
                )
                .unwrap_or_default();
            }
        }
    }
    output
}

// REQ: PQC-ALG-001
#[test]
fn ntt_base_mul_computes_negacyclic_convolution() {
    let left = pseudo_poly(11);
    let right = pseudo_poly(19);
    let mut left_hat = left;
    let mut right_hat = right;
    ntt(&mut left_hat);
    ntt(&mut right_hat);
    let mut product_hat = base_mul(&left_hat, &right_hat);
    inv_ntt(&mut product_hat);
    assert_eq!(product_hat, negacyclic(&left, &right));

    let mut accumulated = [0_u16; N];
    base_mul_add(&mut accumulated, &left_hat, &right_hat);
    assert_eq!(accumulated, base_mul(&left_hat, &right_hat));
}

// REQ: PQC-ALG-001
#[test]
fn compression_matches_the_fips_203_floor_formula() {
    for bits in 1_u32..=11 {
        let mask = 1_u32.wrapping_shl(bits).wrapping_sub(1);
        for value in 0_u16..Q {
            let numerator = u32::from(value).wrapping_shl(bits).wrapping_add(1664);
            let expected =
                u16::try_from(numerator.wrapping_div(u32::from(Q)) & mask).unwrap_or_default();
            assert_eq!(compress(value, bits), Ok(expected), "x={value} d={bits}");
        }
    }
    assert!(compress(0, 0).is_err());
    assert!(compress(0, 12).is_err());
    assert!(compress(Q, 1).is_err());
}

// REQ: PQC-ALG-001
#[test]
fn decompression_rounds_to_nearest_and_rejects_bad_inputs() {
    for bits in 1_u32..=11 {
        let limit = 1_u32.wrapping_shl(bits);
        for value in 0_u16..u16::try_from(limit).unwrap_or_default() {
            let dividend = u32::from(value)
                .wrapping_mul(u32::from(Q))
                .wrapping_add(1_u32.wrapping_shl(bits.wrapping_sub(1)));
            let expected = u16::try_from(dividend.wrapping_shr(bits)).unwrap_or_default();
            assert_eq!(decompress(value, bits), Ok(expected));
        }
        assert!(decompress(u16::try_from(limit).unwrap_or_default(), bits).is_err());
    }
    assert!(decompress(0, 0).is_err());
    assert!(decompress(0, 12).is_err());
}

// REQ: PQC-ALG-001
#[test]
fn compressed_encoding_roundtrips_and_validates() -> Result<()> {
    let poly = pseudo_poly(23);
    for bits in [1_u32, 4, 5, 10, 11] {
        let width = usize::try_from(bits).unwrap_or_default().wrapping_mul(32);
        let mut encoded = [0_u8; 352];
        let prefix = encoded
            .get_mut(..width)
            .ok_or(pqcore_types::Error::internal(1))?;
        encode_compressed(&poly, bits, prefix)?;
        let mut decoded = [0_u16; N];
        decode_compressed(prefix, bits, &mut decoded)?;
        for (original, roundtrip) in poly.iter().zip(decoded.iter()) {
            assert_eq!(compress(*original, bits)?, compress(*roundtrip, bits)?);
        }
        assert!(encode_compressed(&poly, bits, &mut []).is_err());
        assert!(decode_compressed(&[], bits, &mut decoded).is_err());
    }
    let mut invalid = poly;
    if let Some(slot) = invalid.get_mut(0) {
        *slot = Q;
    }
    assert!(encode_compressed(&invalid, 10, &mut [0_u8; 320]).is_err());
    Ok(())
}

// REQ: PQC-ALG-001
#[test]
fn twelve_bit_encoding_is_exact_and_modulus_checked() -> Result<()> {
    let mut poly = pseudo_poly(31);
    if let Some(first) = poly.get_mut(0) {
        *first = 0x123;
    }
    if let Some(second) = poly.get_mut(1) {
        *second = 0xABC;
    }
    let mut encoded = [0_u8; POLY_BYTES];
    encode_poly_12(&poly, &mut encoded)?;
    assert_eq!(encoded.get(..3), Some([0x23_u8, 0xC1, 0xAB].as_slice()));

    let mut decoded = [0_u16; N];
    decode_poly_12_strict(&encoded, &mut decoded)?;
    assert_eq!(decoded, poly);

    let mut malformed = encoded;
    if let Some(byte) = malformed.get_mut(0) {
        *byte = 0x01;
    }
    if let Some(byte) = malformed.get_mut(1) {
        *byte = (*byte & 0xF0) | 0x0D;
    }
    assert!(decode_poly_12_strict(&malformed, &mut decoded).is_err());
    decode_poly_12_lenient(&malformed, &mut decoded)?;
    assert_eq!(decoded.first().copied(), Some(0x0D01));
    assert!(encode_poly_12(&poly, &mut [0_u8; 383]).is_err());
    assert!(decode_poly_12_strict(&[0_u8; 383], &mut decoded).is_err());
    Ok(())
}

fn cbd_reference(bytes: &[u8], eta: u32) -> [i32; N] {
    let mut coefficients = [0_i32; N];
    if eta == 2 {
        for (index, slot) in coefficients.iter_mut().enumerate() {
            let byte = bytes.get(index.wrapping_shr(1)).copied().unwrap_or(0);
            let shift = index.wrapping_rem(2).wrapping_mul(4);
            let t = (u32::from(byte).wrapping_shr(u32::try_from(shift).unwrap_or(0))) & 0x0F;
            let low = i32::try_from((t & 1).wrapping_add((t.wrapping_shr(1)) & 1)).unwrap_or(0);
            let high =
                i32::try_from(((t.wrapping_shr(2)) & 1).wrapping_add((t.wrapping_shr(3)) & 1))
                    .unwrap_or(0);
            *slot = low.wrapping_sub(high);
        }
    } else {
        for (index, slot) in coefficients.iter_mut().enumerate() {
            let bit_offset = index.wrapping_mul(6);
            let byte_offset = bit_offset.wrapping_div(8);
            let shift = u32::try_from(bit_offset.wrapping_rem(8)).unwrap_or(0);
            let b0 = bytes.get(byte_offset).copied().unwrap_or(0);
            let b1 = bytes.get(byte_offset.wrapping_add(1)).copied().unwrap_or(0);
            let extended = u32::from(b0) | u32::from(b1).wrapping_shl(8);
            let t = (extended.wrapping_shr(shift)) & 0x3F;
            let low = i32::try_from(
                (t & 1)
                    .wrapping_add((t.wrapping_shr(1)) & 1)
                    .wrapping_add((t.wrapping_shr(2)) & 1),
            )
            .unwrap_or(0);
            let high = i32::try_from(
                ((t.wrapping_shr(3)) & 1)
                    .wrapping_add((t.wrapping_shr(4)) & 1)
                    .wrapping_add((t.wrapping_shr(5)) & 1),
            )
            .unwrap_or(0);
            *slot = low.wrapping_sub(high);
        }
    }
    coefficients
}

// REQ: PQC-ALG-001
#[test]
fn cbd_sampling_matches_the_reference_definition() -> Result<()> {
    let mut bytes = [0_u8; 192];
    let mut state = 0x9E37_79B9_u32;
    for byte in bytes.iter_mut() {
        state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        *byte = u8::try_from(state.wrapping_shr(24)).unwrap_or_default();
    }
    for eta in [2_u32, 3_u32] {
        let length = usize::try_from(eta).unwrap_or_default().wrapping_mul(64);
        let prefix = bytes
            .get(..length)
            .ok_or(pqcore_types::Error::internal(2))?;
        let mut poly = [0_u16; N];
        sample_cbd(prefix, eta, &mut poly)?;
        let reference = cbd_reference(prefix, eta);
        for (coefficient, expected) in poly.iter().zip(reference.iter()) {
            assert_eq!(*coefficient, canonical(*expected));
        }
    }
    assert!(sample_cbd(&bytes, 1, &mut [0_u16; N]).is_err());
    assert!(sample_cbd(bytes.get(..127).unwrap_or(&[]), 2, &mut [0_u16; N]).is_err());
    assert!(sample_cbd(bytes.get(..191).unwrap_or(&[]), 3, &mut [0_u16; N]).is_err());
    Ok(())
}

// REQ: PQC-ALG-001
#[test]
fn reduce_poly_maps_accumulators_to_canonical_residues() {
    let mut poly = pseudo_poly(41);
    let factor = 5_u16;
    for coefficient in poly.iter_mut() {
        *coefficient = coefficient.wrapping_mul(factor);
    }
    let original = poly;
    reduce_poly(&mut poly);
    for (reduced, source) in poly.iter().zip(original.iter()) {
        assert_eq!(*reduced, canonical(i32::from(*source)));
        assert!(*reduced < Q);
    }
}

// REQ: PQC-ALG-001
#[test]
fn five_accumulated_products_match_the_schoolbook_result() {
    let left = pseudo_poly(23);
    let right = pseudo_poly(29);
    let mut left_hat = left;
    let mut right_hat = right;
    ntt(&mut left_hat);
    ntt(&mut right_hat);
    let mut accumulator = [0_u16; N];
    for _ in 0..5 {
        base_mul_add(&mut accumulator, &left_hat, &right_hat);
    }
    reduce_poly(&mut accumulator);
    inv_ntt(&mut accumulator);

    let product = negacyclic(&left, &right);
    let mut expected = [0_u16; N];
    for _ in 0..5 {
        for (slot, value) in expected.iter_mut().zip(product.iter()) {
            *slot = field_add(*slot, *value);
        }
    }
    assert_eq!(accumulator, expected);
}
