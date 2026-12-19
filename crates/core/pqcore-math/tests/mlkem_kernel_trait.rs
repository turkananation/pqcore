//! Differential tests for the backend-neutral ML-KEM kernel trait.

use pqcore_math::mlkem::{
    N, Poly, Q, base_mul_add, field_add, field_sub, inv_ntt, ntt, reduce_poly, sample_cbd,
};
use pqcore_math::{MlKemKernel, PortableMlKemKernel};
use pqcore_types::Result;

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

fn assert_add_sub(kernel: &impl MlKemKernel, left: &Poly, right: &Poly) -> Result<()> {
    let mut added = *left;
    kernel.add_assign(&mut added, right)?;
    for (actual, (a, b)) in added.iter().zip(left.iter().zip(right.iter())) {
        assert_eq!(*actual, field_add(*a, *b));
    }
    let mut subtracted = *left;
    kernel.sub_assign(&mut subtracted, right)?;
    for (actual, (a, b)) in subtracted.iter().zip(left.iter().zip(right.iter())) {
        assert_eq!(*actual, field_sub(*a, *b));
    }
    Ok(())
}

// REQ: PQC-ALG-001
#[test]
fn portable_kernel_trait_matches_free_functions() -> Result<()> {
    let kernel = PortableMlKemKernel::new();
    for seed in [1_u64, 7, 0xDEAD_BEEF] {
        let left = pseudo_poly(seed);
        let right = pseudo_poly(seed.wrapping_add(99));
        let mut direct = left;
        ntt(&mut direct);
        let mut via_trait = left;
        kernel.ntt(&mut via_trait)?;
        assert_eq!(via_trait, direct);

        let mut direct_inverse = direct;
        inv_ntt(&mut direct_inverse);
        let mut via_inverse = direct;
        kernel.inv_ntt(&mut via_inverse)?;
        assert_eq!(via_inverse, direct_inverse);

        let mut direct_product = [0_u16; N];
        base_mul_add(&mut direct_product, &direct, &right);
        let mut via_product = [0_u16; N];
        kernel.base_mul_add(&mut via_product, &direct, &right)?;
        assert_eq!(via_product, direct_product);

        let mut direct_reduce = via_product;
        reduce_poly(&mut direct_reduce);
        let mut via_reduce = via_product;
        kernel.reduce(&mut via_reduce)?;
        assert_eq!(via_reduce, direct_reduce);

        assert_add_sub(&kernel, &left, &right)?;
    }
    Ok(())
}

// REQ: PQC-ALG-001
#[test]
fn portable_kernel_sample_cbd_matches_free_function() -> Result<()> {
    let kernel = PortableMlKemKernel::new();
    let mut bytes = [0_u8; 192];
    for (index, slot) in bytes.iter_mut().enumerate() {
        *slot = u8::try_from(index.wrapping_mul(37) & 0xFF).unwrap_or_default();
    }
    for eta in [2_u32, 3_u32] {
        let needed = usize::try_from(eta).unwrap_or_default().wrapping_mul(64);
        let input = bytes.get(..needed).unwrap_or_default();
        let mut direct = [0_u16; N];
        sample_cbd(input, eta, &mut direct)?;
        let mut via_trait = [0_u16; N];
        kernel.sample_cbd(input, eta, &mut via_trait)?;
        assert_eq!(via_trait, direct);
    }
    let mut short = [0_u16; N];
    assert!(kernel.sample_cbd(&[0_u8; 4], 2, &mut short).is_err());
    Ok(())
}
