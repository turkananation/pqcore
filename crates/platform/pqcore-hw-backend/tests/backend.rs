//! Hardware kernel backend seam tests.

use pqcore_hw_backend::{
    HwNtt, KernelAccelerator, KernelOperation, KernelRepresentation, SoftwareKernel,
};
use pqcore_math::{NttKernel, NttParams, ntt};
use pqcore_types::Result;

struct ToyParams;

impl NttParams for ToyParams {
    const N: usize = 8;
    const MODULUS: u32 = 17;
    const ROOT: u32 = 2;
}

// REQ: PQC-HW-004
#[test]
fn hardware_backend_is_bit_identical_to_software() -> Result<()> {
    let mut original = [0_u32; 8];
    for (index, slot) in original.iter_mut().enumerate() {
        *slot = u32::try_from(index.wrapping_rem(17)).unwrap_or_default();
    }

    let mut direct = original;
    ntt::<ToyParams>(&mut direct)?;

    let mut accelerated = original;
    let mut backend = HwNtt::<ToyParams, SoftwareKernel<ToyParams>>::new(SoftwareKernel::new());
    backend.forward(&mut accelerated)?;
    assert_eq!(direct, accelerated);

    backend.inverse(&mut accelerated)?;
    assert_eq!(accelerated, original);
    Ok(())
}

// REQ: PQC-HW-004
#[test]
fn masked_representation_is_reserved_but_unsupported() {
    let mut kernel = SoftwareKernel::<ToyParams>::new();
    let mut values = [0_u32; 8];
    assert!(
        kernel
            .execute(
                KernelOperation::NttForward,
                KernelRepresentation::Masked,
                &mut values
            )
            .is_err()
    );
}
