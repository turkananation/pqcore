//! ML-DSA accelerator boundary tests.

use pqcore_hw_backend::KernelRepresentation;
use pqcore_hw_backend::mldsa::{
    HwMlDsaKernel, MlDsaAccelerator, MlDsaOperation, SoftwareMlDsaAccelerator,
};
use pqcore_mldsa::MlDsaKernel;
use pqcore_mldsa::kernel::PortableMlDsaKernel;
use pqcore_mldsa::ntt::{N, Poly};
use pqcore_mldsa::reduce::Q_I32;
use pqcore_types::Result;

fn pseudo_poly(seed: u64) -> Poly {
    let mut state = seed;
    let mut poly = [0_i32; N];
    for slot in poly.iter_mut() {
        state = state
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        let word = u32::try_from(state.wrapping_shr(32) & 0xFFFF_FFFF).unwrap_or_default();
        let residue = i32::try_from(
            word.checked_rem(pqcore_mldsa::reduce::Q)
                .unwrap_or_default(),
        )
        .unwrap_or_default();
        *slot = residue.wrapping_sub(Q_I32.wrapping_shr(1));
    }
    poly
}

// REQ: PQC-HW-004
#[test]
fn hardware_adapter_is_bit_identical_to_portable() -> Result<()> {
    let portable = PortableMlDsaKernel::new();
    let hardware = HwMlDsaKernel::new(SoftwareMlDsaAccelerator::new());
    let left = pseudo_poly(7);
    let right = pseudo_poly(11);

    let mut portable_ntt = left;
    let mut hardware_ntt = left;
    portable.ntt(&mut portable_ntt)?;
    hardware.ntt(&mut hardware_ntt)?;
    assert_eq!(hardware_ntt, portable_ntt);

    let mut portable_inv = portable_ntt;
    let mut hardware_inv = hardware_ntt;
    portable.inv_ntt(&mut portable_inv)?;
    hardware.inv_ntt(&mut hardware_inv)?;
    assert_eq!(hardware_inv, portable_inv);

    let mut portable_product = [0_i32; N];
    let mut hardware_product = [0_i32; N];
    portable.pointwise_mul(&mut portable_product, &portable_ntt, &right)?;
    hardware.pointwise_mul(&mut hardware_product, &hardware_ntt, &right)?;
    assert_eq!(hardware_product, portable_product);

    let mut portable_reduced = portable_product;
    let mut hardware_reduced = hardware_product;
    portable.reduce(&mut portable_reduced)?;
    hardware.reduce(&mut hardware_reduced)?;
    assert_eq!(hardware_reduced, portable_reduced);

    let mut portable_canonical = portable_reduced;
    let mut hardware_canonical = hardware_reduced;
    portable.caddq(&mut portable_canonical)?;
    hardware.caddq(&mut hardware_canonical)?;
    assert_eq!(hardware_canonical, portable_canonical);

    let mut portable_sub = portable_canonical;
    let mut hardware_sub = hardware_canonical;
    portable.csubq(&mut portable_sub)?;
    hardware.csubq(&mut hardware_sub)?;
    assert_eq!(hardware_sub, portable_sub);
    Ok(())
}

// REQ: PQC-HW-004
#[test]
fn accelerator_rejects_wrong_lengths() {
    let accelerator = SoftwareMlDsaAccelerator::new();
    let mut short = [0_i32; 4];
    assert!(
        accelerator
            .execute(
                MlDsaOperation::NttForward,
                KernelRepresentation::Plain,
                &mut short,
                &[]
            )
            .is_err()
    );
    let mut values = [0_i32; N];
    let operand = [0_i32; 4];
    assert!(
        accelerator
            .execute(
                MlDsaOperation::PointwiseMultiply,
                KernelRepresentation::Plain,
                &mut values,
                &operand
            )
            .is_err()
    );
}

// REQ: PQC-HW-004
/// The masked representation is the reserved PQC-HW-008 seam. It is
/// intentionally unsupported: the reference accelerator must reject it
/// instead of treating masked shares as plain coefficients, and must leave the
/// buffer untouched when it does.
#[test]
fn masked_representation_is_reserved_but_unsupported() {
    let accelerator = SoftwareMlDsaAccelerator::new();
    let original = [0_i32; N];
    let operand = [0_i32; N];
    let operations = [
        MlDsaOperation::NttForward,
        MlDsaOperation::NttInverse,
        MlDsaOperation::PointwiseMultiply,
        MlDsaOperation::Reduce,
        MlDsaOperation::CaddQ,
        MlDsaOperation::CsubQ,
    ];
    for operation in operations {
        let mut values = original;
        let result = accelerator.execute(
            operation,
            KernelRepresentation::Masked,
            &mut values,
            &operand,
        );
        assert!(result.is_err());
        assert_eq!(values, original);
    }
}
