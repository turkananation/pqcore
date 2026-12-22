//! Lane-structured LMS/LM-OTS backend.
//!
//! This crate is a separate, `no_std`, allocation-free, safe-Rust backend for
//! the [`pqcore_lms::kernel::LmsKernel`] contract. Chain and tree-node batches
//! are handed to the four-way SHA-2 backend ([`pqcore_hash_simd`]) for SHA-256
//! parameter sets and to the four-way Keccak backend ([`pqcore_keccak_simd`])
//! for SHAKE256 sets; the portable kernel drives the lanes.
//!
//! It contains no architecture-specific intrinsics and no `unsafe`. No speedup
//! or side-channel claim is made; the evidence is bit-identical differential
//! testing against the portable reference kernel.

#![no_std]
#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::unreachable,
    clippy::todo,
    clippy::unimplemented,
    clippy::indexing_slicing
)]

use pqcore_hash::multibuffer::MultibufferHash;
use pqcore_hash_simd::SimdMultibuffer;
use pqcore_keccak_simd::SimdKeccakKernel;
use pqcore_lms::kernel::{LmsKernel, PortableLmsKernel};
use pqcore_lms::params::{LmOtsParams, LmsHash};
use pqcore_types::Result;

/// Number of independent lanes per group.
pub const LANES: usize = 4;

/// Four-way hash backend selected for a parameter set's hash function.
enum Backend {
    /// AVX2/NEON four-way SHA-256 with a portable fallback.
    Sha2(SimdMultibuffer),
    /// AVX2/NEON four-way Keccak (SHAKE256) with a scalar fallback.
    Shake(SimdKeccakKernel),
}

impl Backend {
    /// Picks the accelerated backend matching `hash`.
    fn select(hash: LmsHash) -> Self {
        if hash.is_shake() {
            Self::Shake(SimdKeccakKernel::new())
        } else {
            Self::Sha2(SimdMultibuffer::new())
        }
    }

    /// Borrows the backend as the multi-buffer trait object.
    fn multibuffer(&self) -> &dyn MultibufferHash {
        match self {
            Self::Sha2(backend) => backend,
            Self::Shake(backend) => backend,
        }
    }
}

/// Lane-structured LMS kernel.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct SimdLmsKernel;

impl SimdLmsKernel {
    /// Creates the stateless backend.
    pub const fn new() -> Self {
        Self
    }
}

impl LmsKernel for SimdLmsKernel {
    fn hash(&self, params: LmOtsParams, parts: &[&[u8]], out: &mut [u8]) -> Result<()> {
        PortableLmsKernel::new().hash(params, parts, out)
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
        let backend = Backend::select(params.hash());
        PortableLmsKernel::new().chain_batch_with(
            backend.multibuffer(),
            params,
            id,
            q,
            chains,
            starts,
            steps,
            values,
        )
    }

    fn chain_batch_with<M: MultibufferHash + ?Sized>(
        &self,
        multibuffer: &M,
        params: LmOtsParams,
        id: &[u8; 16],
        q: u32,
        chains: &[u16],
        starts: &[u8],
        steps: &[u8],
        values: &mut [u8],
    ) -> Result<()> {
        PortableLmsKernel::new().chain_batch_with(
            multibuffer,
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
        let backend = Backend::select(params.hash());
        PortableLmsKernel::new().tree_hash_batch_with(
            backend.multibuffer(),
            params,
            id,
            nodes,
            domains,
            children,
            outputs,
        )
    }

    fn tree_hash_batch_with<M: MultibufferHash + ?Sized>(
        &self,
        multibuffer: &M,
        params: LmOtsParams,
        id: &[u8; 16],
        nodes: &[u32],
        domains: &[u16],
        children: &[u8],
        outputs: &mut [u8],
    ) -> Result<()> {
        PortableLmsKernel::new().tree_hash_batch_with(
            multibuffer,
            params,
            id,
            nodes,
            domains,
            children,
            outputs,
        )
    }
}
