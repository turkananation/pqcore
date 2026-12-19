//! Bit-identical differential tests: lane-structured backend vs portable kernel.

use std::collections::BTreeMap;
use std::fs;

use pqcore_math::mlkem::{
    N, Poly, Q, base_mul_add, field_add, field_sub, inv_ntt, ntt, reduce_poly, sample_cbd,
};
use pqcore_math::{MlKemKernel, PortableMlKemKernel};
use pqcore_mlkem_simd::SimdMlKemKernel;
use pqcore_types::{Error, Result};

const CORPUS_PATH: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../../testdata/mlkem/kat_MLKEM_512.rsp"
);

fn pseudo_poly(seed: u64) -> Poly {
    let mut state = seed;
    let mut poly = [0_u16; N];
    for slot in poly.iter_mut() {
        state = state
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        let raw = u16::try_from(state.wrapping_shr(32) & 0xFFFF).unwrap_or_default();
        *slot = u16::try_from(u32::from(raw).checked_rem(u32::from(Q)).unwrap_or_default())
            .unwrap_or_default();
    }
    poly
}

fn compare_all(
    portable: &impl MlKemKernel,
    simd: &SimdMlKemKernel,
    left: &Poly,
    right: &Poly,
) -> Result<()> {
    let mut portable_ntt = *left;
    let mut simd_ntt = *left;
    portable.ntt(&mut portable_ntt)?;
    simd.ntt(&mut simd_ntt)?;
    assert_eq!(simd_ntt, portable_ntt);

    let mut reference_ntt = *left;
    ntt(&mut reference_ntt);
    assert_eq!(portable_ntt, reference_ntt);

    let mut portable_inv = portable_ntt;
    let mut simd_inv = simd_ntt;
    portable.inv_ntt(&mut portable_inv)?;
    simd.inv_ntt(&mut simd_inv)?;
    assert_eq!(simd_inv, portable_inv);
    let mut reference_inv = reference_ntt;
    inv_ntt(&mut reference_inv);
    assert_eq!(portable_inv, reference_inv);

    let mut right_hat = *right;
    portable.ntt(&mut right_hat)?;
    let mut portable_product = [0_u16; N];
    let mut simd_product = [0_u16; N];
    portable.base_mul_add(&mut portable_product, &portable_ntt, &right_hat)?;
    simd.base_mul_add(&mut simd_product, &simd_ntt, &right_hat)?;
    assert_eq!(simd_product, portable_product);
    let mut reference_product = [0_u16; N];
    base_mul_add(&mut reference_product, &reference_ntt, &right_hat);
    assert_eq!(portable_product, reference_product);

    let mut portable_reduced = portable_product;
    let mut simd_reduced = simd_product;
    reduce_poly(&mut portable_reduced);
    simd.reduce(&mut simd_reduced)?;
    assert_eq!(simd_reduced, portable_reduced);

    let mut portable_sum = portable_reduced;
    let mut simd_sum = simd_reduced;
    portable.add_assign(&mut portable_sum, right)?;
    simd.add_assign(&mut simd_sum, right)?;
    assert_eq!(simd_sum, portable_sum);
    for (value, (a, b)) in simd_sum
        .iter()
        .zip(portable_reduced.iter().zip(right.iter()))
    {
        assert_eq!(*value, field_add(*a, *b));
    }

    let mut portable_difference = portable_reduced;
    let mut simd_difference = simd_reduced;
    portable.sub_assign(&mut portable_difference, right)?;
    simd.sub_assign(&mut simd_difference, right)?;
    assert_eq!(simd_difference, portable_difference);
    for (value, (a, b)) in simd_difference
        .iter()
        .zip(portable_reduced.iter().zip(right.iter()))
    {
        assert_eq!(*value, field_sub(*a, *b));
    }
    Ok(())
}

// REQ: PQC-ALG-001
#[test]
fn simd_and_portable_kernels_are_bit_identical_on_deterministic_inputs() -> Result<()> {
    let portable = PortableMlKemKernel::new();
    let simd = SimdMlKemKernel::new();
    let zero = [0_u16; N];
    let mut max = [0_u16; N];
    max.fill(Q.wrapping_sub(1));
    let mut sparse = [0_u16; N];
    for index in [0_usize, 1, 2, 127, 128, 254, 255] {
        if let Some(slot) = sparse.get_mut(index) {
            *slot = 1;
        }
    }
    let inputs = [
        (zero, zero),
        (max, max),
        (sparse, sparse),
        (pseudo_poly(1), pseudo_poly(2)),
        (pseudo_poly(0xCAFE), pseudo_poly(0xBEEF)),
        (pseudo_poly(0xFFFF_FFFF), pseudo_poly(0x1234_5678)),
    ];
    for (left, right) in inputs {
        compare_all(&portable, &simd, &left, &right)?;
    }
    Ok(())
}

// REQ: PQC-ALG-001
#[test]
fn simd_and_portable_kernels_match_on_corpus_derived_polynomials() -> Result<()> {
    let portable = PortableMlKemKernel::new();
    let simd = SimdMlKemKernel::new();
    let text = fs::read_to_string(CORPUS_PATH).map_err(|_| Error::internal(0x0F01))?;
    let mut fields = BTreeMap::new();
    for line in text.lines().take(11) {
        let (key, value) = line
            .split_once(" = ")
            .ok_or_else(|| Error::invalid_argument(0x0F02))?;
        if fields.insert(key, value).is_some() {
            return Err(Error::invalid_argument(0x0F03));
        }
    }
    let mut seeds = [0_u64; 3];
    for (index, key) in ["d", "z", "msg"].iter().enumerate() {
        let value = fields
            .get(key)
            .ok_or_else(|| Error::invalid_argument(0x0F04))?;
        let mut folded = 0_u64;
        for pair in value.as_bytes().as_chunks::<2>().0 {
            let text = core::str::from_utf8(pair).map_err(|_| Error::invalid_argument(0x0F05))?;
            let byte = u8::from_str_radix(text, 16).map_err(|_| Error::invalid_argument(0x0F06))?;
            folded = folded.wrapping_mul(257).wrapping_add(u64::from(byte));
        }
        if let Some(slot) = seeds.get_mut(index) {
            *slot = folded | 1;
        }
    }
    let left_seed = seeds.first().copied().unwrap_or(1);
    let right_seed = seeds.get(1).copied().unwrap_or(2);
    for offset in 0..8_u64 {
        let left = pseudo_poly(left_seed.wrapping_add(offset));
        let right = pseudo_poly(right_seed.wrapping_add(offset));
        compare_all(&portable, &simd, &left, &right)?;
    }
    Ok(())
}

// REQ: PQC-ALG-001
#[test]
fn simd_sample_cbd_and_accumulation_match_portable() -> Result<()> {
    let portable = PortableMlKemKernel::new();
    let simd = SimdMlKemKernel::new();
    let mut bytes = [0_u8; 192];
    for (index, slot) in bytes.iter_mut().enumerate() {
        *slot = u8::try_from(index.wrapping_mul(53).wrapping_add(7) & 0xFF).unwrap_or_default();
    }
    for eta in [2_u32, 3_u32] {
        let needed = usize::try_from(eta).unwrap_or_default().wrapping_mul(64);
        let input = bytes.get(..needed).unwrap_or_default();
        let mut portable_poly = [0_u16; N];
        let mut simd_poly = [0_u16; N];
        portable.sample_cbd(input, eta, &mut portable_poly)?;
        simd.sample_cbd(input, eta, &mut simd_poly)?;
        assert_eq!(simd_poly, portable_poly);
        let mut reference = [0_u16; N];
        sample_cbd(input, eta, &mut reference)?;
        assert_eq!(portable_poly, reference);
    }
    let mut portable_acc = [0_u16; N];
    let mut simd_acc = [0_u16; N];
    let left = pseudo_poly(41);
    let right = pseudo_poly(43);
    let mut left_hat = left;
    let mut right_hat = right;
    ntt(&mut left_hat);
    ntt(&mut right_hat);
    for _ in 0..5 {
        portable.base_mul_add(&mut portable_acc, &left_hat, &right_hat)?;
        simd.base_mul_add(&mut simd_acc, &left_hat, &right_hat)?;
    }
    assert_eq!(simd_acc, portable_acc);
    Ok(())
}
