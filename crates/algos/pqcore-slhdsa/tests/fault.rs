//! Fault-injection test for the redundant SLH-DSA signing computation.
//!
//! The signing engine computes the signature twice and compares the two
//! encodings. This test corrupts every kernel output of the second pass and
//! requires the release to fail, so the comparison is what protects the
//! secret-dependent computation.

#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic)]

use std::cell::Cell;

use pqcore_slhdsa::address::Address;
use pqcore_slhdsa::kernel::{PortableSlhDsaKernel, SlhDsaKernel, WotsChainBatch};
use pqcore_slhdsa::params::SlhDsaParams;
use pqcore_slhdsa::{SlhDsaSha2_128f, SlhDsaSha2_128fSignature};
use pqcore_types::Result;

const XI: [u8; 48] = [0x11; 48];
const CONTEXT: &[u8] = b"";
const MESSAGE: &[u8] = b"fault message";
const OPT_RAND: [u8; 16] = [0x22; 16];

/// Delegating kernel that corrupts every output after `fault_from` calls.
struct FaultKernel {
    inner: PortableSlhDsaKernel,
    calls: Cell<usize>,
    fault_from: usize,
}

impl FaultKernel {
    fn new(fault_from: usize) -> Self {
        Self {
            inner: PortableSlhDsaKernel::new(),
            calls: Cell::new(0),
            fault_from,
        }
    }

    fn calls(&self) -> usize {
        self.calls.get()
    }

    fn corrupt(&self) -> bool {
        let next = self.calls.get().wrapping_add(1);
        self.calls.set(next);
        next > self.fault_from
    }
}

fn corrupt_bytes(corrupt: bool, out: &mut [u8]) {
    if corrupt {
        for byte in out.iter_mut() {
            *byte ^= 0xFF;
        }
    }
}

impl SlhDsaKernel for FaultKernel {
    fn f<P: SlhDsaParams>(
        &self,
        pk_seed: &[u8],
        address: &Address,
        message: &[u8],
        out: &mut [u8],
    ) -> Result<()> {
        self.inner.f::<P>(pk_seed, address, message, out)?;
        corrupt_bytes(self.corrupt(), out);
        Ok(())
    }

    fn h<P: SlhDsaParams>(
        &self,
        pk_seed: &[u8],
        address: &Address,
        message: &[u8],
        out: &mut [u8],
    ) -> Result<()> {
        self.inner.h::<P>(pk_seed, address, message, out)?;
        corrupt_bytes(self.corrupt(), out);
        Ok(())
    }

    fn t<P: SlhDsaParams>(
        &self,
        pk_seed: &[u8],
        address: &Address,
        message: &[u8],
        out: &mut [u8],
    ) -> Result<()> {
        self.inner.t::<P>(pk_seed, address, message, out)?;
        corrupt_bytes(self.corrupt(), out);
        Ok(())
    }

    fn prf<P: SlhDsaParams>(
        &self,
        pk_seed: &[u8],
        sk_seed: &[u8],
        address: &Address,
        out: &mut [u8],
    ) -> Result<()> {
        self.inner.prf::<P>(pk_seed, sk_seed, address, out)?;
        corrupt_bytes(self.corrupt(), out);
        Ok(())
    }

    fn prf_msg<P: SlhDsaParams>(
        &self,
        sk_prf: &[u8],
        opt_rand: &[u8],
        message: &[&[u8]],
        out: &mut [u8],
    ) -> Result<()> {
        self.inner.prf_msg::<P>(sk_prf, opt_rand, message, out)?;
        corrupt_bytes(self.corrupt(), out);
        Ok(())
    }

    fn h_msg<P: SlhDsaParams>(
        &self,
        randomizer: &[u8],
        pk_seed: &[u8],
        pk_root: &[u8],
        message: &[&[u8]],
        out: &mut [u8],
    ) -> Result<()> {
        self.inner
            .h_msg::<P>(randomizer, pk_seed, pk_root, message, out)?;
        corrupt_bytes(self.corrupt(), out);
        Ok(())
    }

    fn wots_chain_batch<P: SlhDsaParams>(
        &self,
        pk_seed: &[u8],
        address: &Address,
        batch: &mut WotsChainBatch<'_>,
    ) -> Result<()> {
        self.inner.wots_chain_batch::<P>(pk_seed, address, batch)?;
        let corrupt = self.corrupt();
        let outputs = &mut *batch.outputs;
        corrupt_bytes(corrupt, outputs);
        Ok(())
    }

    fn tree_hash_batch<P: SlhDsaParams>(
        &self,
        left: &[u8],
        right: &[u8],
        pk_seed: &[u8],
        addresses: &[Address],
        outputs: &mut [u8],
    ) -> Result<()> {
        self.inner
            .tree_hash_batch::<P>(left, right, pk_seed, addresses, outputs)?;
        corrupt_bytes(self.corrupt(), outputs);
        Ok(())
    }

    fn fors_leaf_batch<P: SlhDsaParams>(
        &self,
        secrets: &[u8],
        pk_seed: &[u8],
        addresses: &[Address],
        outputs: &mut [u8],
    ) -> Result<()> {
        self.inner
            .fors_leaf_batch::<P>(secrets, pk_seed, addresses, outputs)?;
        corrupt_bytes(self.corrupt(), outputs);
        Ok(())
    }
}

#[test]
fn a_fault_in_the_second_signing_pass_is_detected() -> Result<()> {
    let (public, secret) = SlhDsaSha2_128f::keygen_derand(&XI)?;
    let mut signature = SlhDsaSha2_128fSignature::zeroed();

    // First run: count the total kernel calls of one honest signature.
    let counting = FaultKernel::new(usize::MAX);
    SlhDsaSha2_128f::sign_with_kernel(
        &counting,
        &secret,
        MESSAGE,
        CONTEXT,
        &OPT_RAND,
        &mut signature,
    )?;
    let total = counting.calls();
    assert!(total > 4, "unexpectedly few kernel calls: {total}");
    SlhDsaSha2_128f::verify(&public, MESSAGE, CONTEXT, &signature)?;

    // PRF_msg and H_msg run once; everything else runs in both passes.
    let inside = total.saturating_sub(2) / 2;
    let second_pass = total.saturating_sub(inside);
    // Second run: corrupt every call of the redundant pass.
    let faulty = FaultKernel::new(second_pass);
    let mut corrupted = SlhDsaSha2_128fSignature::zeroed();
    assert!(
        SlhDsaSha2_128f::sign_with_kernel(
            &faulty,
            &secret,
            MESSAGE,
            CONTEXT,
            &OPT_RAND,
            &mut corrupted,
        )
        .is_err(),
        "a fault in the redundant pass must not release a signature"
    );
    Ok(())
}
