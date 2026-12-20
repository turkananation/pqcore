//! Bit-identical differential tests: lane-structured backend vs portable kernel.

use pqcore_mldsa::MlDsaKernel;
use pqcore_mldsa::kernel::PortableMlDsaKernel;
use pqcore_mldsa::ntt::{N, Poly, inv_ntt, ntt, pointwise_mul};
use pqcore_mldsa::reduce::{Q, Q_I32, caddq, csubq, reduce32};
use pqcore_mldsa_simd::SimdMlDsaKernel;
use pqcore_types::Result;

const EDGE_VALUES: [i32; 12] = [
    0,
    1,
    -1,
    2,
    -2,
    Q_I32.wrapping_sub(1),
    Q_I32.wrapping_sub(2),
    Q_I32.wrapping_neg(),
    Q_I32.wrapping_shr(1),
    Q_I32.wrapping_shr(1).wrapping_neg(),
    12_345,
    -12_345,
];

fn pseudo_poly(seed: u64) -> Poly {
    let mut state = seed;
    let mut poly = [0_i32; N];
    for slot in poly.iter_mut() {
        state = state
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        let word = u32::try_from(state.wrapping_shr(32) & 0xFFFF_FFFF).unwrap_or_default();
        let residue = i32::try_from(word.checked_rem(Q).unwrap_or_default()).unwrap_or_default();
        *slot = residue.wrapping_sub(Q_I32.wrapping_shr(1));
    }
    poly
}

fn edge_poly(offset: usize) -> Poly {
    let mut poly = [0_i32; N];
    let rotated = EDGE_VALUES.iter().cycle().skip(offset);
    for (slot, value) in poly.iter_mut().zip(rotated) {
        *slot = *value;
    }
    poly
}

fn compare_transforms(
    portable: &PortableMlDsaKernel,
    simd: &SimdMlDsaKernel,
    input: &Poly,
) -> Result<()> {
    let mut portable_ntt = *input;
    let mut simd_ntt = *input;
    portable.ntt(&mut portable_ntt)?;
    simd.ntt(&mut simd_ntt)?;
    assert_eq!(simd_ntt, portable_ntt);
    let mut reference = *input;
    ntt(&mut reference);
    assert_eq!(portable_ntt, reference);

    let mut portable_inv = portable_ntt;
    let mut simd_inv = simd_ntt;
    portable.inv_ntt(&mut portable_inv)?;
    simd.inv_ntt(&mut simd_inv)?;
    assert_eq!(simd_inv, portable_inv);
    let mut reference_inv = reference;
    inv_ntt(&mut reference_inv);
    assert_eq!(portable_inv, reference_inv);
    Ok(())
}

fn compare_pointwise(
    portable: &PortableMlDsaKernel,
    simd: &SimdMlDsaKernel,
    left: &Poly,
    right: &Poly,
) -> Result<()> {
    let mut portable_raw = [0_i32; N];
    let mut simd_raw = [0_i32; N];
    portable.pointwise_mul(&mut portable_raw, left, right)?;
    simd.pointwise_mul(&mut simd_raw, left, right)?;
    assert_eq!(simd_raw, portable_raw);
    assert_eq!(portable_raw, pointwise_mul(left, right));

    let mut left_hat = *left;
    let mut right_hat = *right;
    portable.ntt(&mut left_hat)?;
    portable.ntt(&mut right_hat)?;
    let mut portable_product = [0_i32; N];
    let mut simd_product = [0_i32; N];
    portable.pointwise_mul(&mut portable_product, &left_hat, &right_hat)?;
    simd.pointwise_mul(&mut simd_product, &left_hat, &right_hat)?;
    assert_eq!(simd_product, portable_product);
    Ok(())
}

fn compare_canonicalization(
    portable: &PortableMlDsaKernel,
    simd: &SimdMlDsaKernel,
    input: &Poly,
) -> Result<()> {
    let mut portable_reduced = *input;
    let mut simd_reduced = *input;
    portable.reduce(&mut portable_reduced)?;
    simd.reduce(&mut simd_reduced)?;
    assert_eq!(simd_reduced, portable_reduced);
    for (value, original) in simd_reduced.iter().zip(input.iter()) {
        assert_eq!(*value, reduce32(*original));
    }

    let mut portable_canonical = simd_reduced;
    let mut simd_canonical = simd_reduced;
    portable.caddq(&mut portable_canonical)?;
    simd.caddq(&mut simd_canonical)?;
    assert_eq!(simd_canonical, portable_canonical);
    for (value, original) in simd_canonical.iter().zip(simd_reduced.iter()) {
        assert_eq!(*value, caddq(*original));
        assert!((0..Q_I32).contains(value));
    }

    let mut oversized = [0_i32; N];
    for (slot, value) in oversized.iter_mut().zip(portable_canonical.iter()) {
        *slot = value.wrapping_add(Q_I32);
    }
    let mut portable_sub = oversized;
    let mut simd_sub = oversized;
    portable.csubq(&mut portable_sub)?;
    simd.csubq(&mut simd_sub)?;
    assert_eq!(simd_sub, portable_sub);
    for (value, original) in simd_sub.iter().zip(oversized.iter()) {
        assert_eq!(*value, csubq(*original));
    }
    Ok(())
}

fn compare_case(
    portable: &PortableMlDsaKernel,
    simd: &SimdMlDsaKernel,
    left: &Poly,
    right: &Poly,
) -> Result<()> {
    compare_transforms(portable, simd, left)?;
    compare_pointwise(portable, simd, left, right)?;
    compare_canonicalization(portable, simd, left)?;
    compare_canonicalization(portable, simd, right)
}

// REQ: PQC-ALG-002
#[test]
fn simd_and_portable_kernels_are_bit_identical_on_edge_inputs() -> Result<()> {
    let portable = PortableMlDsaKernel::new();
    let simd = SimdMlDsaKernel::new();
    let zero = [0_i32; N];
    let maximum = [Q_I32.wrapping_sub(1); N];
    let minimum = [Q_I32.wrapping_neg(); N];
    let inputs = [
        (zero, zero),
        (maximum, maximum),
        (minimum, minimum),
        (maximum, minimum),
        (edge_poly(0), edge_poly(5)),
        (pseudo_poly(1), pseudo_poly(2)),
        (pseudo_poly(0xCAFE), pseudo_poly(0xBEEF)),
        (pseudo_poly(0xFFFF_FFFF), pseudo_poly(0x1234_5678)),
    ];
    for (left, right) in inputs {
        compare_case(&portable, &simd, &left, &right)?;
    }
    Ok(())
}

// REQ: PQC-ALG-002
#[test]
fn simd_and_portable_kernels_agree_over_many_pseudorandom_polynomials() -> Result<()> {
    let portable = PortableMlDsaKernel::new();
    let simd = SimdMlDsaKernel::new();
    let mut seed = 0x9E37_79B9_7F4A_7C15_u64;
    for _ in 0..32_u32 {
        seed = seed
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        let left = pseudo_poly(seed);
        let right = pseudo_poly(seed ^ 0xA5A5_A5A5_A5A5_A5A5);
        compare_case(&portable, &simd, &left, &right)?;
    }
    Ok(())
}
