//! Lane-structured XMSS/WOTS+ backend.
//!
//! This crate is a separate, `no_std`, allocation-free, safe-Rust backend for
//! the [`pqcore_xmss::kernel::XmssKernel`] contract. WOTS+ chain waves and
//! L-tree/Merkle node batches are handed to the four-way SHA-2 backend
//! ([`pqcore_hash_simd`]) for SHA-256 parameter sets and to the four-way Keccak
//! backend ([`pqcore_keccak_simd`]) for SHAKE256 sets; the portable kernel
//! drives the lanes.
//!
//! No architecture intrinsics and no `unsafe` are used here. No speedup or
//! side-channel claim is made; the evidence is bit-identical differential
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
use pqcore_types::Result;
use pqcore_xmss::address::Address;
use pqcore_xmss::kernel::{PortableXmssKernel, XmssKernel};
use pqcore_xmss::params::XmssHash;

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
    fn select(hash: XmssHash) -> Self {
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

/// Lane-structured XMSS kernel.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct SimdXmssKernel;

impl SimdXmssKernel {
    /// Creates the stateless backend.
    pub const fn new() -> Self {
        Self
    }
}

impl XmssKernel for SimdXmssKernel {
    fn f(&self, hash: XmssHash, key: &[u8], message: &[u8], out: &mut [u8]) -> Result<()> {
        PortableXmssKernel::new().f(hash, key, message, out)
    }

    fn h(&self, hash: XmssHash, key: &[u8], message: &[u8], out: &mut [u8]) -> Result<()> {
        PortableXmssKernel::new().h(hash, key, message, out)
    }

    fn h_msg(&self, hash: XmssHash, key: &[u8], parts: &[&[u8]], out: &mut [u8]) -> Result<()> {
        PortableXmssKernel::new().h_msg(hash, key, parts, out)
    }

    fn prf(&self, hash: XmssHash, key: &[u8], address: &[u8; 32], out: &mut [u8]) -> Result<()> {
        PortableXmssKernel::new().prf(hash, key, address, out)
    }

    fn prf_keygen(
        &self,
        hash: XmssHash,
        key: &[u8],
        seed: &[u8],
        address: &[u8; 32],
        out: &mut [u8],
    ) -> Result<()> {
        PortableXmssKernel::new().prf_keygen(hash, key, seed, address, out)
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
        let backend = Backend::select(hash);
        PortableXmssKernel::new().chain_batch_with(
            backend.multibuffer(),
            hash,
            address,
            seed,
            starts,
            steps,
            values,
        )
    }

    fn chain_batch_with<M: MultibufferHash + ?Sized>(
        &self,
        multibuffer: &M,
        hash: XmssHash,
        address: Address,
        seed: &[u8],
        starts: &[u32],
        steps: &[u32],
        values: &mut [u8],
    ) -> Result<()> {
        PortableXmssKernel::new().chain_batch_with(
            multibuffer,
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
        let backend = Backend::select(hash);
        PortableXmssKernel::new().ltree_batch_with(
            backend.multibuffer(),
            hash,
            address,
            left,
            right,
            seed,
            outputs,
        )
    }

    fn ltree_batch_with<M: MultibufferHash + ?Sized>(
        &self,
        multibuffer: &M,
        hash: XmssHash,
        address: Address,
        left: &[u8],
        right: &[u8],
        seed: &[u8],
        outputs: &mut [u8],
    ) -> Result<()> {
        PortableXmssKernel::new().ltree_batch_with(
            multibuffer,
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
        let backend = Backend::select(hash);
        PortableXmssKernel::new().tree_hash_batch_with(
            backend.multibuffer(),
            hash,
            address,
            left,
            right,
            seed,
            outputs,
        )
    }

    fn tree_hash_batch_with<M: MultibufferHash + ?Sized>(
        &self,
        multibuffer: &M,
        hash: XmssHash,
        address: Address,
        left: &[u8],
        right: &[u8],
        seed: &[u8],
        outputs: &mut [u8],
    ) -> Result<()> {
        PortableXmssKernel::new().tree_hash_batch_with(
            multibuffer,
            hash,
            address,
            left,
            right,
            seed,
            outputs,
        )
    }
}
