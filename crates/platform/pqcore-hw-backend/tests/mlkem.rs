//! ML-KEM accelerator boundary tests.

use pqcore_hw_backend::KernelRepresentation;
use pqcore_hw_backend::mlkem::{
    HwMlKemKernel, MlKemAccelerator, MlKemOperation, SoftwareMlKemAccelerator,
};
use pqcore_math::mlkem::{Poly, Q};
use pqcore_math::{MlKemKernel, PortableMlKemKernel};
use pqcore_types::Result;

fn pseudo_poly(seed: u16) -> Poly {
    let mut state = u32::from(seed).wrapping_mul(2_654_435_761).wrapping_add(1);
    let mut poly = [0_u16; 256];
    for slot in poly.iter_mut() {
        state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        *slot = u16::try_from(
            state
                .wrapping_shr(16)
                .checked_rem(u32::from(Q))
                .unwrap_or_default(),
        )
        .unwrap_or_default();
    }
    poly
}

// REQ: PQC-HW-004
#[test]
fn hardware_adapter_is_bit_identical_to_portable() -> Result<()> {
    let portable = PortableMlKemKernel::new();
    let hardware = HwMlKemKernel::new(SoftwareMlKemAccelerator::new());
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

    let mut portable_accumulator = [0_u16; 256];
    let mut hardware_accumulator = [0_u16; 256];
    portable.base_mul_add(&mut portable_accumulator, &portable_ntt, &right)?;
    hardware.base_mul_add(&mut hardware_accumulator, &hardware_ntt, &right)?;
    assert_eq!(hardware_accumulator, portable_accumulator);

    let mut portable_reduced = portable_accumulator;
    let mut hardware_reduced = hardware_accumulator;
    portable.reduce(&mut portable_reduced)?;
    hardware.reduce(&mut hardware_reduced)?;
    assert_eq!(hardware_reduced, portable_reduced);

    let addend = pseudo_poly(13);
    let mut portable_sum = portable_reduced;
    let mut hardware_sum = hardware_reduced;
    portable.add_assign(&mut portable_sum, &addend)?;
    hardware.add_assign(&mut hardware_sum, &addend)?;
    assert_eq!(hardware_sum, portable_sum);

    let mut portable_difference = portable_sum;
    let mut hardware_difference = hardware_sum;
    portable.sub_assign(&mut portable_difference, &right)?;
    hardware.sub_assign(&mut hardware_difference, &right)?;
    assert_eq!(hardware_difference, portable_difference);

    let bytes = [0x5A_u8; 128];
    let mut portable_cbd = [0_u16; 256];
    let mut hardware_cbd = [0_u16; 256];
    portable.sample_cbd(&bytes, 2, &mut portable_cbd)?;
    hardware.sample_cbd(&bytes, 2, &mut hardware_cbd)?;
    assert_eq!(hardware_cbd, portable_cbd);
    Ok(())
}

// REQ: PQC-HW-004
#[test]
fn accelerator_rejects_wrong_lengths() {
    let accelerator = SoftwareMlKemAccelerator::new();
    let mut short = [0_u16; 4];
    assert!(
        accelerator
            .execute(
                MlKemOperation::NttForward,
                KernelRepresentation::Plain,
                &mut short,
                &[],
                &[],
            )
            .is_err()
    );
    let mut values = [0_u16; 256];
    let operand = [0_u16; 4];
    assert!(
        accelerator
            .execute(
                MlKemOperation::AddAssign,
                KernelRepresentation::Plain,
                &mut values,
                &[],
                &operand,
            )
            .is_err()
    );
    assert!(
        accelerator
            .execute(
                MlKemOperation::BaseMulAdd,
                KernelRepresentation::Plain,
                &mut values,
                &operand,
                &operand,
            )
            .is_err()
    );
    let mut poly = [0_u16; 4];
    assert!(
        accelerator
            .sample_cbd(KernelRepresentation::Plain, &[0_u8; 8], 2, &mut poly)
            .is_err()
    );
}

// REQ: PQC-HW-004
/// The marker-level ML-KEM entry points produce identical key pairs,
/// ciphertexts, and shared secrets through the portable kernel and the
/// hardware adapter backed by its software reference accelerator.
#[test]
fn kem_entry_points_match_portable() -> Result<()> {
    use pqcore_math::PortableMlKemKernel;
    use pqcore_mlkem::MlKem512;

    let portable = PortableMlKemKernel::new();
    let hardware = HwMlKemKernel::new(SoftwareMlKemAccelerator::new());
    let (public_portable, secret_portable) =
        MlKem512::keygen_derand_with_kernel(&portable, &[7_u8; 32], &[9_u8; 32])?;
    let (public_hardware, secret_hardware) =
        MlKem512::keygen_derand_with_kernel(&hardware, &[7_u8; 32], &[9_u8; 32])?;
    assert_eq!(public_portable.as_bytes(), public_hardware.as_bytes());
    assert_eq!(
        secret_portable.as_secret_slice(),
        secret_hardware.as_secret_slice()
    );

    let (ciphertext_portable, shared_portable) =
        MlKem512::encaps_derand_with_kernel(&portable, &public_portable, &[3_u8; 32])?;
    let (ciphertext_hardware, shared_hardware) =
        MlKem512::encaps_derand_with_kernel(&hardware, &public_hardware, &[3_u8; 32])?;
    assert_eq!(
        ciphertext_portable.as_bytes(),
        ciphertext_hardware.as_bytes()
    );
    assert_eq!(
        shared_portable.as_secret_slice(),
        shared_hardware.as_secret_slice()
    );

    let decapsulated_portable =
        MlKem512::decaps_with_kernel(&portable, &secret_portable, &ciphertext_portable)?;
    let decapsulated_hardware =
        MlKem512::decaps_with_kernel(&hardware, &secret_hardware, &ciphertext_hardware)?;
    assert_eq!(
        decapsulated_portable.as_secret_slice(),
        decapsulated_hardware.as_secret_slice()
    );
    assert_eq!(
        decapsulated_portable.as_secret_slice(),
        shared_portable.as_secret_slice()
    );
    Ok(())
}

// REQ: PQC-HW-004
/// The masked representation is the reserved PQC-HW-008 seam. It is
/// intentionally unsupported: the reference accelerator must reject it
/// instead of treating masked shares as plain coefficients, and must leave the
/// buffer untouched when it does.
#[test]
fn masked_representation_is_reserved_but_unsupported() {
    let accelerator = SoftwareMlKemAccelerator::new();
    let original = [0_u16; 256];
    let operand = [0_u16; 256];
    let operations = [
        MlKemOperation::NttForward,
        MlKemOperation::NttInverse,
        MlKemOperation::BaseMulAdd,
        MlKemOperation::Reduce,
        MlKemOperation::AddAssign,
        MlKemOperation::SubAssign,
    ];
    for operation in operations {
        let mut values = original;
        let result = accelerator.execute(
            operation,
            KernelRepresentation::Masked,
            &mut values,
            &operand,
            &operand,
        );
        assert!(result.is_err());
        assert_eq!(values, original);
    }
    let mut poly = original;
    assert!(
        accelerator
            .sample_cbd(KernelRepresentation::Masked, &[0_u8; 128], 2, &mut poly)
            .is_err()
    );
    assert_eq!(poly, original);
}
