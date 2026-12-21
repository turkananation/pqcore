//! LMS/HSS accelerator boundary.
//!
//! [`LmsAccelerator`] is the datapath contract, [`HwLmsKernel`] adapts an
//! accelerator to [`pqcore_lms::kernel::LmsKernel`], and
//! [`SoftwareLmsAccelerator`] is the bit-identical software reference used for
//! differential tests.
//!
//! Only [`KernelRepresentation::Plain`] is supported. The masked
//! representation is the reserved seam for PQC-HW-008 and is always
//! rejected. No real hardware, speedup, or side-channel resistance is
//! claimed.

use pqcore_lms::kernel::{LmsKernel, PortableLmsKernel};
use pqcore_lms::params::LmOtsParams;
use pqcore_types::error::{Error, Result};

use crate::KernelRepresentation;

const DETAIL_REPRESENTATION: u32 = 0x0B22;

fn require_plain(representation: KernelRepresentation) -> Result<()> {
    if matches!(representation, KernelRepresentation::Plain) {
        Ok(())
    } else {
        Err(Error::unsupported(DETAIL_REPRESENTATION))
    }
}

/// Named LMS operations a backend may offload.
#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LmsOperation {
    /// Domain-separated LMS hash.
    Hash = 0,
    /// LM-OTS chain batch.
    ChainBatch = 1,
    /// Merkle tree-node batch.
    TreeHashBatch = 2,
}

/// Datapath accelerator for LMS kernel operations.
///
/// Every method has a portable default, so a software accelerator is the
/// empty implementation and a hardware driver overrides only what it
/// offloads.
pub trait LmsAccelerator {
    /// Computes a domain-separated LMS hash.
    ///
    /// # Errors
    ///
    /// Rejects non-plain representations and propagates datapath failures.
    fn hash(
        &self,
        representation: KernelRepresentation,
        params: LmOtsParams,
        parts: &[&[u8]],
        out: &mut [u8],
    ) -> Result<()> {
        require_plain(representation)?;
        PortableLmsKernel::new().hash(params, parts, out)
    }

    /// Advances a batch of LM-OTS chains.
    ///
    /// # Errors
    ///
    /// Rejects non-plain representations and propagates datapath failures.
    #[allow(clippy::too_many_arguments)]
    fn chain_batch(
        &self,
        representation: KernelRepresentation,
        params: LmOtsParams,
        id: &[u8; 16],
        q: u32,
        chains: &[u16],
        starts: &[u8],
        steps: &[u8],
        values: &mut [u8],
    ) -> Result<()> {
        require_plain(representation)?;
        PortableLmsKernel::new().chain_batch(params, id, q, chains, starts, steps, values)
    }

    /// Hashes a batch of Merkle tree nodes.
    ///
    /// # Errors
    ///
    /// Rejects non-plain representations and propagates datapath failures.
    #[allow(clippy::too_many_arguments)]
    fn tree_hash_batch(
        &self,
        representation: KernelRepresentation,
        params: LmOtsParams,
        id: &[u8; 16],
        nodes: &[u32],
        domains: &[u16],
        children: &[u8],
        outputs: &mut [u8],
    ) -> Result<()> {
        require_plain(representation)?;
        PortableLmsKernel::new().tree_hash_batch(params, id, nodes, domains, children, outputs)
    }
}

/// Hardware-backed LMS kernel for accelerator `A`.
pub struct HwLmsKernel<A: LmsAccelerator> {
    accelerator: A,
}

impl<A: LmsAccelerator> HwLmsKernel<A> {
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

impl<A: LmsAccelerator> LmsKernel for HwLmsKernel<A> {
    fn hash(&self, params: LmOtsParams, parts: &[&[u8]], out: &mut [u8]) -> Result<()> {
        self.accelerator
            .hash(KernelRepresentation::Plain, params, parts, out)
    }

    fn chain_batch(
        &self,
        params: LmOtsParams,
        id: &[u8; 16],
        q: u32,
        chains: &[u16],
        starts: &[u8],
        steps: &[u8],
        values: &mut [u8],
    ) -> Result<()> {
        self.accelerator.chain_batch(
            KernelRepresentation::Plain,
            params,
            id,
            q,
            chains,
            starts,
            steps,
            values,
        )
    }

    fn tree_hash_batch(
        &self,
        params: LmOtsParams,
        id: &[u8; 16],
        nodes: &[u32],
        domains: &[u16],
        children: &[u8],
        outputs: &mut [u8],
    ) -> Result<()> {
        self.accelerator.tree_hash_batch(
            KernelRepresentation::Plain,
            params,
            id,
            nodes,
            domains,
            children,
            outputs,
        )
    }
}

/// Software accelerator implementing the same boundary as hardware.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct SoftwareLmsAccelerator;

impl SoftwareLmsAccelerator {
    /// Creates the software accelerator.
    pub const fn new() -> Self {
        Self
    }
}

impl LmsAccelerator for SoftwareLmsAccelerator {}

#[cfg(test)]
mod tests {
    use super::{HwLmsKernel, LmsAccelerator, SoftwareLmsAccelerator};
    use crate::KernelRepresentation;
    use pqcore_lms::kernel::{LmsKernel, PortableLmsKernel};
    use pqcore_lms::params::{LmOtsParams, LmsHash};

    #[test]
    fn hardware_adapter_matches_portable() {
        let adapter = HwLmsKernel::new(SoftwareLmsAccelerator::new());
        let portable = PortableLmsKernel::new();
        let params = LmOtsParams::new(LmsHash::Sha256, 4);
        let mut adapted = [0_u8; 32];
        let mut reference = [0_u8; 32];
        assert!(adapter.hash(params, &[b"a", b"b"], &mut adapted).is_ok());
        assert!(portable.hash(params, &[b"a", b"b"], &mut reference).is_ok());
        assert_eq!(adapted, reference);
    }

    #[test]
    fn masked_representation_is_rejected() {
        let accelerator = SoftwareLmsAccelerator::new();
        let params = LmOtsParams::new(LmsHash::Sha256, 8);
        let mut out = [0_u8; 32];
        assert!(
            accelerator
                .hash(KernelRepresentation::Masked, params, &[b"x"], &mut out)
                .is_err()
        );
    }
}
