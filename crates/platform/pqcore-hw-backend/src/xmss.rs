//! XMSS/XMSS^MT accelerator boundary.
//!
//! [`XmssAccelerator`] is the datapath contract, [`HwXmssKernel`] adapts an
//! accelerator to [`pqcore_xmss::kernel::XmssKernel`], and
//! [`SoftwareXmssAccelerator`] is the bit-identical software reference.
//!
//! Only [`KernelRepresentation::Plain`] is supported; the masked
//! representation is always rejected. No real hardware, speedup, or
//! side-channel resistance is claimed.

use pqcore_types::error::{Error, Result};
use pqcore_xmss::address::Address;
use pqcore_xmss::kernel::{PortableXmssKernel, XmssKernel};
use pqcore_xmss::params::XmssHash;

use crate::KernelRepresentation;

const DETAIL_REPRESENTATION: u32 = 0x0B32;

fn require_plain(representation: KernelRepresentation) -> Result<()> {
    if matches!(representation, KernelRepresentation::Plain) {
        Ok(())
    } else {
        Err(Error::unsupported(DETAIL_REPRESENTATION))
    }
}

/// Named XMSS operations a backend may offload.
#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum XmssOperation {
    /// `F`.
    F = 0,
    /// `H`.
    H = 1,
    /// `H_msg`.
    HMsg = 2,
    /// `PRF`.
    Prf = 3,
    /// `PRFkeygen`.
    PrfKeygen = 4,
    /// WOTS+ chain batch.
    WotsChainBatch = 5,
    /// L-tree batch.
    LtreeBatch = 6,
    /// Merkle tree-node batch.
    TreeHashBatch = 7,
}

/// Datapath accelerator for XMSS kernel operations.
pub trait XmssAccelerator {
    /// Computes `F`.
    ///
    /// # Errors
    ///
    /// Rejects non-plain representations and propagates datapath failures.
    fn f(
        &self,
        representation: KernelRepresentation,
        hash: XmssHash,
        key: &[u8],
        message: &[u8],
        out: &mut [u8],
    ) -> Result<()> {
        require_plain(representation)?;
        PortableXmssKernel::new().f(hash, key, message, out)
    }

    /// Computes `H`.
    ///
    /// # Errors
    ///
    /// Rejects non-plain representations and propagates datapath failures.
    fn h(
        &self,
        representation: KernelRepresentation,
        hash: XmssHash,
        key: &[u8],
        message: &[u8],
        out: &mut [u8],
    ) -> Result<()> {
        require_plain(representation)?;
        PortableXmssKernel::new().h(hash, key, message, out)
    }

    /// Computes `H_msg`.
    ///
    /// # Errors
    ///
    /// Rejects non-plain representations and propagates datapath failures.
    fn h_msg(
        &self,
        representation: KernelRepresentation,
        hash: XmssHash,
        key: &[u8],
        parts: &[&[u8]],
        out: &mut [u8],
    ) -> Result<()> {
        require_plain(representation)?;
        PortableXmssKernel::new().h_msg(hash, key, parts, out)
    }

    /// Computes `PRF`.
    ///
    /// # Errors
    ///
    /// Rejects non-plain representations and propagates datapath failures.
    fn prf(
        &self,
        representation: KernelRepresentation,
        hash: XmssHash,
        key: &[u8],
        address: &[u8; 32],
        out: &mut [u8],
    ) -> Result<()> {
        require_plain(representation)?;
        PortableXmssKernel::new().prf(hash, key, address, out)
    }

    /// Computes `PRFkeygen`.
    ///
    /// # Errors
    ///
    /// Rejects non-plain representations and propagates datapath failures.
    fn prf_keygen(
        &self,
        representation: KernelRepresentation,
        hash: XmssHash,
        key: &[u8],
        seed: &[u8],
        address: &[u8; 32],
        out: &mut [u8],
    ) -> Result<()> {
        require_plain(representation)?;
        PortableXmssKernel::new().prf_keygen(hash, key, seed, address, out)
    }

    /// Runs a batch of WOTS+ chains.
    ///
    /// # Errors
    ///
    /// Rejects non-plain representations and propagates datapath failures.
    #[allow(clippy::too_many_arguments)]
    fn chain_batch(
        &self,
        representation: KernelRepresentation,
        hash: XmssHash,
        address: Address,
        seed: &[u8],
        starts: &[u32],
        steps: &[u32],
        values: &mut [u8],
    ) -> Result<()> {
        require_plain(representation)?;
        PortableXmssKernel::new().chain_batch(hash, address, seed, starts, steps, values)
    }

    /// Runs an L-tree batch.
    ///
    /// # Errors
    ///
    /// Rejects non-plain representations and propagates datapath failures.
    #[allow(clippy::too_many_arguments)]
    fn ltree_batch(
        &self,
        representation: KernelRepresentation,
        hash: XmssHash,
        address: Address,
        left: &[u8],
        right: &[u8],
        seed: &[u8],
        outputs: &mut [u8],
    ) -> Result<()> {
        require_plain(representation)?;
        PortableXmssKernel::new().ltree_batch(hash, address, left, right, seed, outputs)
    }

    /// Runs a Merkle tree-node batch.
    ///
    /// # Errors
    ///
    /// Rejects non-plain representations and propagates datapath failures.
    #[allow(clippy::too_many_arguments)]
    fn tree_hash_batch(
        &self,
        representation: KernelRepresentation,
        hash: XmssHash,
        address: Address,
        left: &[u8],
        right: &[u8],
        seed: &[u8],
        outputs: &mut [u8],
    ) -> Result<()> {
        require_plain(representation)?;
        PortableXmssKernel::new().tree_hash_batch(hash, address, left, right, seed, outputs)
    }
}

/// Hardware-backed XMSS kernel for accelerator `A`.
pub struct HwXmssKernel<A: XmssAccelerator> {
    accelerator: A,
}

impl<A: XmssAccelerator> HwXmssKernel<A> {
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

impl<A: XmssAccelerator> XmssKernel for HwXmssKernel<A> {
    fn f(&self, hash: XmssHash, key: &[u8], message: &[u8], out: &mut [u8]) -> Result<()> {
        self.accelerator
            .f(KernelRepresentation::Plain, hash, key, message, out)
    }

    fn h(&self, hash: XmssHash, key: &[u8], message: &[u8], out: &mut [u8]) -> Result<()> {
        self.accelerator
            .h(KernelRepresentation::Plain, hash, key, message, out)
    }

    fn h_msg(&self, hash: XmssHash, key: &[u8], parts: &[&[u8]], out: &mut [u8]) -> Result<()> {
        self.accelerator
            .h_msg(KernelRepresentation::Plain, hash, key, parts, out)
    }

    fn prf(&self, hash: XmssHash, key: &[u8], address: &[u8; 32], out: &mut [u8]) -> Result<()> {
        self.accelerator
            .prf(KernelRepresentation::Plain, hash, key, address, out)
    }

    fn prf_keygen(
        &self,
        hash: XmssHash,
        key: &[u8],
        seed: &[u8],
        address: &[u8; 32],
        out: &mut [u8],
    ) -> Result<()> {
        self.accelerator
            .prf_keygen(KernelRepresentation::Plain, hash, key, seed, address, out)
    }

    fn chain_batch(
        &self,
        hash: XmssHash,
        address: Address,
        seed: &[u8],
        starts: &[u32],
        steps: &[u32],
        values: &mut [u8],
    ) -> Result<()> {
        self.accelerator.chain_batch(
            KernelRepresentation::Plain,
            hash,
            address,
            seed,
            starts,
            steps,
            values,
        )
    }

    fn ltree_batch(
        &self,
        hash: XmssHash,
        address: Address,
        left: &[u8],
        right: &[u8],
        seed: &[u8],
        outputs: &mut [u8],
    ) -> Result<()> {
        self.accelerator.ltree_batch(
            KernelRepresentation::Plain,
            hash,
            address,
            left,
            right,
            seed,
            outputs,
        )
    }

    fn tree_hash_batch(
        &self,
        hash: XmssHash,
        address: Address,
        left: &[u8],
        right: &[u8],
        seed: &[u8],
        outputs: &mut [u8],
    ) -> Result<()> {
        self.accelerator.tree_hash_batch(
            KernelRepresentation::Plain,
            hash,
            address,
            left,
            right,
            seed,
            outputs,
        )
    }
}

/// Software accelerator implementing the same boundary as hardware.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct SoftwareXmssAccelerator;

impl SoftwareXmssAccelerator {
    /// Creates the software accelerator.
    pub const fn new() -> Self {
        Self
    }
}

impl XmssAccelerator for SoftwareXmssAccelerator {}

#[cfg(test)]
mod tests {
    use super::{HwXmssKernel, SoftwareXmssAccelerator, XmssAccelerator};
    use crate::KernelRepresentation;
    use pqcore_xmss::kernel::{PortableXmssKernel, XmssKernel};
    use pqcore_xmss::params::XmssHash;

    #[test]
    fn hardware_adapter_matches_portable() {
        let adapter = HwXmssKernel::new(SoftwareXmssAccelerator::new());
        let portable = PortableXmssKernel::new();
        let hash = XmssHash::Sha2_256;
        let key = [1_u8; 32];
        let message = [2_u8; 32];
        let mut adapted = [0_u8; 32];
        let mut reference = [0_u8; 32];
        assert!(adapter.f(hash, &key, &message, &mut adapted).is_ok());
        assert!(portable.f(hash, &key, &message, &mut reference).is_ok());
        assert_eq!(adapted, reference);
    }

    #[test]
    fn masked_representation_is_rejected() {
        let accelerator = SoftwareXmssAccelerator::new();
        let mut out = [0_u8; 32];
        assert!(
            accelerator
                .f(
                    KernelRepresentation::Masked,
                    XmssHash::Sha2_256,
                    &[0_u8; 32],
                    &[0_u8; 32],
                    &mut out,
                )
                .is_err()
        );
    }
}
