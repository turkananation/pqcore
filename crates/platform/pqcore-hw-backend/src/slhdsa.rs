//! SLH-DSA accelerator boundary.
//!
//! This module mirrors the ML-DSA hardware seam for the SLH-DSA kernel:
//! [`SlhDsaAccelerator`] is the datapath contract, [`HwSlhDsaKernel`] adapts an
//! accelerator to [`pqcore_slhdsa::kernel::SlhDsaKernel`], and
//! [`SoftwareSlhDsaAccelerator`] is the bit-identical software reference used
//! for differential tests.
//!
//! Only [`KernelRepresentation::Plain`] is supported. The masked
//! representation is the reserved seam for PQC-HW-008 and is always rejected.
//! No real hardware, speedup, or side-channel resistance is claimed.

use pqcore_slhdsa::SlhDsaParams;
use pqcore_slhdsa::address::Address;
use pqcore_slhdsa::kernel::{PortableSlhDsaKernel, SlhDsaKernel, WotsChainBatch};
use pqcore_types::error::{Error, Result};

use crate::KernelRepresentation;

const DETAIL_REPRESENTATION: u32 = 0x0B12;

fn require_plain(representation: KernelRepresentation) -> Result<()> {
    if matches!(representation, KernelRepresentation::Plain) {
        Ok(())
    } else {
        Err(Error::unsupported(DETAIL_REPRESENTATION))
    }
}

/// Datapath accelerator for SLH-DSA kernel operations.
///
/// Every method has a portable default so a software accelerator is the empty
/// implementation and a hardware driver overrides only the operations it
/// offloads. `P` selects the FIPS 205 parameter set.
pub trait SlhDsaAccelerator {
    /// Computes `F`.
    ///
    /// # Errors
    ///
    /// Rejects non-plain representations and propagates datapath failures.
    fn f<P: SlhDsaParams>(
        &self,
        representation: KernelRepresentation,
        pk_seed: &[u8],
        address: &Address,
        message: &[u8],
        out: &mut [u8],
    ) -> Result<()> {
        require_plain(representation)?;
        PortableSlhDsaKernel::new().f::<P>(pk_seed, address, message, out)
    }

    /// Computes `H`.
    ///
    /// # Errors
    ///
    /// Rejects non-plain representations and propagates datapath failures.
    fn h<P: SlhDsaParams>(
        &self,
        representation: KernelRepresentation,
        pk_seed: &[u8],
        address: &Address,
        message: &[u8],
        out: &mut [u8],
    ) -> Result<()> {
        require_plain(representation)?;
        PortableSlhDsaKernel::new().h::<P>(pk_seed, address, message, out)
    }

    /// Computes `T_len`.
    ///
    /// # Errors
    ///
    /// Rejects non-plain representations and propagates datapath failures.
    fn t<P: SlhDsaParams>(
        &self,
        representation: KernelRepresentation,
        pk_seed: &[u8],
        address: &Address,
        message: &[u8],
        out: &mut [u8],
    ) -> Result<()> {
        require_plain(representation)?;
        PortableSlhDsaKernel::new().t::<P>(pk_seed, address, message, out)
    }

    /// Computes `PRF`.
    ///
    /// # Errors
    ///
    /// Rejects non-plain representations and propagates datapath failures.
    fn prf<P: SlhDsaParams>(
        &self,
        representation: KernelRepresentation,
        pk_seed: &[u8],
        sk_seed: &[u8],
        address: &Address,
        out: &mut [u8],
    ) -> Result<()> {
        require_plain(representation)?;
        PortableSlhDsaKernel::new().prf::<P>(pk_seed, sk_seed, address, out)
    }

    /// Computes `PRF_msg`.
    ///
    /// # Errors
    ///
    /// Rejects non-plain representations and propagates datapath failures.
    fn prf_msg<P: SlhDsaParams>(
        &self,
        representation: KernelRepresentation,
        sk_prf: &[u8],
        opt_rand: &[u8],
        message: &[&[u8]],
        out: &mut [u8],
    ) -> Result<()> {
        require_plain(representation)?;
        PortableSlhDsaKernel::new().prf_msg::<P>(sk_prf, opt_rand, message, out)
    }

    /// Computes `H_msg`.
    ///
    /// # Errors
    ///
    /// Rejects non-plain representations and propagates datapath failures.
    fn h_msg<P: SlhDsaParams>(
        &self,
        representation: KernelRepresentation,
        randomizer: &[u8],
        pk_seed: &[u8],
        pk_root: &[u8],
        message: &[&[u8]],
        out: &mut [u8],
    ) -> Result<()> {
        require_plain(representation)?;
        PortableSlhDsaKernel::new().h_msg::<P>(randomizer, pk_seed, pk_root, message, out)
    }

    /// Computes a batch of WOTS+ chain endpoints.
    ///
    /// # Errors
    ///
    /// Rejects non-plain representations and propagates datapath failures.
    fn wots_chain_batch<P: SlhDsaParams>(
        &self,
        representation: KernelRepresentation,
        pk_seed: &[u8],
        address: &Address,
        batch: &mut WotsChainBatch<'_>,
    ) -> Result<()> {
        require_plain(representation)?;
        PortableSlhDsaKernel::new().wots_chain_batch::<P>(pk_seed, address, batch)
    }

    /// Computes a batch of tree-node compressions.
    ///
    /// # Errors
    ///
    /// Rejects non-plain representations and propagates datapath failures.
    fn tree_hash_batch<P: SlhDsaParams>(
        &self,
        representation: KernelRepresentation,
        left: &[u8],
        right: &[u8],
        pk_seed: &[u8],
        addresses: &[Address],
        outputs: &mut [u8],
    ) -> Result<()> {
        require_plain(representation)?;
        PortableSlhDsaKernel::new().tree_hash_batch::<P>(left, right, pk_seed, addresses, outputs)
    }

    /// Computes a batch of FORS leaf hashes.
    ///
    /// # Errors
    ///
    /// Rejects non-plain representations and propagates datapath failures.
    fn fors_leaf_batch<P: SlhDsaParams>(
        &self,
        representation: KernelRepresentation,
        secrets: &[u8],
        pk_seed: &[u8],
        addresses: &[Address],
        outputs: &mut [u8],
    ) -> Result<()> {
        require_plain(representation)?;
        PortableSlhDsaKernel::new().fors_leaf_batch::<P>(secrets, pk_seed, addresses, outputs)
    }
}

/// Hardware-backed SLH-DSA kernel for accelerator `A`.
pub struct HwSlhDsaKernel<A: SlhDsaAccelerator> {
    accelerator: A,
}

impl<A: SlhDsaAccelerator> HwSlhDsaKernel<A> {
    /// Creates the backend.
    pub const fn new(accelerator: A) -> Self {
        Self { accelerator }
    }

    /// Returns the accelerator.
    pub const fn accelerator(&self) -> &A {
        &self.accelerator
    }

    /// Returns the accelerator mutably.
    pub fn accelerator_mut(&mut self) -> &mut A {
        &mut self.accelerator
    }
}

impl<A: SlhDsaAccelerator> SlhDsaKernel for HwSlhDsaKernel<A> {
    fn f<P: SlhDsaParams>(
        &self,
        pk_seed: &[u8],
        address: &Address,
        message: &[u8],
        out: &mut [u8],
    ) -> Result<()> {
        self.accelerator
            .f::<P>(KernelRepresentation::Plain, pk_seed, address, message, out)
    }

    fn h<P: SlhDsaParams>(
        &self,
        pk_seed: &[u8],
        address: &Address,
        message: &[u8],
        out: &mut [u8],
    ) -> Result<()> {
        self.accelerator
            .h::<P>(KernelRepresentation::Plain, pk_seed, address, message, out)
    }

    fn t<P: SlhDsaParams>(
        &self,
        pk_seed: &[u8],
        address: &Address,
        message: &[u8],
        out: &mut [u8],
    ) -> Result<()> {
        self.accelerator
            .t::<P>(KernelRepresentation::Plain, pk_seed, address, message, out)
    }

    fn prf<P: SlhDsaParams>(
        &self,
        pk_seed: &[u8],
        sk_seed: &[u8],
        address: &Address,
        out: &mut [u8],
    ) -> Result<()> {
        self.accelerator
            .prf::<P>(KernelRepresentation::Plain, pk_seed, sk_seed, address, out)
    }

    fn prf_msg<P: SlhDsaParams>(
        &self,
        sk_prf: &[u8],
        opt_rand: &[u8],
        message: &[&[u8]],
        out: &mut [u8],
    ) -> Result<()> {
        self.accelerator
            .prf_msg::<P>(KernelRepresentation::Plain, sk_prf, opt_rand, message, out)
    }

    fn h_msg<P: SlhDsaParams>(
        &self,
        randomizer: &[u8],
        pk_seed: &[u8],
        pk_root: &[u8],
        message: &[&[u8]],
        out: &mut [u8],
    ) -> Result<()> {
        self.accelerator.h_msg::<P>(
            KernelRepresentation::Plain,
            randomizer,
            pk_seed,
            pk_root,
            message,
            out,
        )
    }

    fn wots_chain_batch<P: SlhDsaParams>(
        &self,
        pk_seed: &[u8],
        address: &Address,
        batch: &mut WotsChainBatch<'_>,
    ) -> Result<()> {
        self.accelerator
            .wots_chain_batch::<P>(KernelRepresentation::Plain, pk_seed, address, batch)
    }

    fn tree_hash_batch<P: SlhDsaParams>(
        &self,
        left: &[u8],
        right: &[u8],
        pk_seed: &[u8],
        addresses: &[Address],
        outputs: &mut [u8],
    ) -> Result<()> {
        self.accelerator.tree_hash_batch::<P>(
            KernelRepresentation::Plain,
            left,
            right,
            pk_seed,
            addresses,
            outputs,
        )
    }

    fn fors_leaf_batch<P: SlhDsaParams>(
        &self,
        secrets: &[u8],
        pk_seed: &[u8],
        addresses: &[Address],
        outputs: &mut [u8],
    ) -> Result<()> {
        self.accelerator.fors_leaf_batch::<P>(
            KernelRepresentation::Plain,
            secrets,
            pk_seed,
            addresses,
            outputs,
        )
    }
}

/// Software accelerator implementing the same boundary as hardware.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct SoftwareSlhDsaAccelerator;

impl SoftwareSlhDsaAccelerator {
    /// Creates the stateless software accelerator.
    pub const fn new() -> Self {
        Self
    }
}

impl SlhDsaAccelerator for SoftwareSlhDsaAccelerator {}

#[cfg(test)]
mod tests {
    use super::{HwSlhDsaKernel, SlhDsaAccelerator, SoftwareSlhDsaAccelerator};
    use crate::KernelRepresentation;
    use pqcore_slhdsa::SlhDsaSha2_128f;
    use pqcore_slhdsa::address::{Address, AddressType};
    use pqcore_slhdsa::kernel::{PortableSlhDsaKernel, SlhDsaKernel};
    use pqcore_types::Result;

    #[test]
    fn hardware_adapter_matches_portable() -> Result<()> {
        let adapter = HwSlhDsaKernel::new(SoftwareSlhDsaAccelerator::new());
        let portable = PortableSlhDsaKernel::new();
        let mut address = Address::new();
        address.set_type_and_clear(AddressType::WotsHash);
        let seed = [5_u8; 16];
        let input = [6_u8; 16];
        let mut adapted = [0_u8; 16];
        let mut reference = [0_u8; 16];
        adapter.f::<SlhDsaSha2_128f>(&seed, &address, &input, &mut adapted)?;
        portable.f::<SlhDsaSha2_128f>(&seed, &address, &input, &mut reference)?;
        assert_eq!(adapted, reference);
        Ok(())
    }

    #[test]
    fn masked_representation_is_rejected() {
        let accelerator = SoftwareSlhDsaAccelerator::new();
        let address = Address::new();
        let mut out = [0_u8; 16];
        assert!(
            accelerator
                .f::<SlhDsaSha2_128f>(
                    KernelRepresentation::Masked,
                    &[0_u8; 16],
                    &address,
                    &[0_u8; 16],
                    &mut out,
                )
                .is_err()
        );
    }
}
