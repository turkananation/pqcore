//! LM-OTS one-time signatures (RFC 8554 Sections 4-5, SP 800-208).
//!
//! Chain inputs are `I || u32str(q) || u16str(i) || u8str(j) || tmp`, the
//! checksum covers the first `n*8/w` coefficients of `Q`, and the public-key
//! compression uses `D_PBLC = 0x8080`. All hashing goes through
//! [`LmsKernel`] so a backend can replace the chain and tree batches.

use pqcore_types::error::{Error, Result};

use crate::hash::{Hasher, MAX_N};
use crate::kernel::{LmsKernel, max_chain};
use crate::params::LmOtsParams;
use crate::util::{put, slice, slice_mut};

/// LM-OTS public-key compression domain (RFC 8554).
pub const D_PBLC: u16 = 0x8080;
/// LM-OTS message-digest domain (RFC 8554).
pub const D_MESG: u16 = 0x8181;
/// LMS leaf domain (RFC 8554).
pub const D_LEAF: u16 = 0x8282;
/// LMS interior-node domain (RFC 8554).
pub const D_INTR: u16 = 0x8383;
/// Domain used by SP 800-208 private-key expansion.
pub const D_PRIV: u8 = 0xFF;

const DETAIL_LENGTH: u32 = 0x0210;
const DETAIL_RANGE: u32 = 0x0211;
const DETAIL_AUTH: u32 = 0x0212;

/// Largest `p` over all approved LM-OTS sets.
pub const MAX_P: usize = 265;

/// Extracts the `i`-th `w`-bit coefficient of `s` (RFC 8554 Section 3.1.3).
pub fn coef(s: &[u8], i: usize, w: u32) -> u8 {
    if !matches!(w, 1 | 2 | 4 | 8) {
        return 0;
    }
    let per_byte = 8_usize
        .checked_div(usize::try_from(w).unwrap_or(1))
        .unwrap_or(1)
        .max(1);
    let byte_index = i.checked_div(per_byte).unwrap_or(0);
    let position = i.checked_rem(per_byte).unwrap_or(0);
    let shift = 8_usize.saturating_sub(
        usize::try_from(w)
            .unwrap_or(1)
            .saturating_mul(position.saturating_add(1)),
    );
    let mask = max_chain(w);
    let byte = s.get(byte_index).copied().unwrap_or(0);
    (byte.wrapping_shr(u32::try_from(shift).unwrap_or(0))) & mask
}

/// Computes the RFC 8554 checksum of `q`, already shifted by `ls`.
pub fn checksum(q: &[u8], params: LmOtsParams) -> u16 {
    let w = params.w();
    let digits = params
        .n()
        .saturating_mul(8)
        .checked_div(usize::try_from(w).unwrap_or(1))
        .unwrap_or(0);
    let max = u32::from(max_chain(w));
    let mut sum = 0_u32;
    for i in 0..digits {
        let value = u32::from(coef(q, i, w));
        sum = sum.wrapping_add(max.wrapping_sub(value));
    }
    let shifted = sum.wrapping_shl(params.ls());
    u16::try_from(shifted & 0xFFFF).unwrap_or(0)
}

/// Extracts coefficient `i` of `Q || Cksm(Q)` without materializing the
/// concatenation.
pub fn digit(q: &[u8], cksm: u16, i: usize, w: u32) -> u8 {
    let n = q.len();
    let per_byte = 8_usize
        .checked_div(usize::try_from(w).unwrap_or(1))
        .unwrap_or(1)
        .max(1);
    let byte_index = i.checked_div(per_byte).unwrap_or(0);
    let position = i.checked_rem(per_byte).unwrap_or(0);
    let shift = 8_usize.saturating_sub(
        usize::try_from(w)
            .unwrap_or(1)
            .saturating_mul(position.saturating_add(1)),
    );
    let mask = max_chain(w);
    let byte = if byte_index < n {
        q.get(byte_index).copied().unwrap_or(0)
    } else {
        let checksum_bytes = cksm.to_be_bytes();
        checksum_bytes
            .get(byte_index.saturating_sub(n))
            .copied()
            .unwrap_or(0)
    };
    byte.wrapping_shr(u32::try_from(shift).unwrap_or(0)) & mask
}

/// Advances one chain in place.
///
/// # Errors
///
/// Rejects an out-of-range chain interval or a kernel failure.
#[allow(clippy::too_many_arguments)]
pub fn chain<K: LmsKernel>(
    kernel: &K,
    params: LmOtsParams,
    id: &[u8; 16],
    q: u32,
    chain_index: u16,
    start: u8,
    steps: u8,
    value: &mut [u8],
) -> Result<()> {
    kernel.chain_batch(params, id, q, &[chain_index], &[start], &[steps], value)
}

/// Derives one LM-OTS private element (SP 800-208 Section 6.1).
///
/// # Errors
///
/// Propagates kernel failures.
pub fn private_element<K: LmsKernel>(
    kernel: &K,
    params: LmOtsParams,
    id: &[u8; 16],
    q: u32,
    index: u16,
    seed: &[u8],
    out: &mut [u8],
) -> Result<()> {
    let index_bytes = index.to_be_bytes();
    kernel.hash(
        params,
        &[id, &q.to_be_bytes(), &index_bytes, &[D_PRIV], seed],
        out,
    )
}

/// Computes the LM-OTS public key `K` for leaf `q`.
///
/// # Errors
///
/// Propagates kernel failures and rejects `out` of the wrong length.
#[allow(clippy::too_many_lines)]
pub fn ots_public_key<K: LmsKernel>(
    kernel: &K,
    params: LmOtsParams,
    id: &[u8; 16],
    q: u32,
    seed: &[u8],
    out: &mut [u8],
) -> Result<()> {
    let n = params.n();
    let p = params.p();
    if out.len() != n {
        return Err(Error::invalid_length(DETAIL_LENGTH));
    }
    let max = u32::from(max_chain(params.w()));
    let mut values = [0_u8; MAX_P * MAX_N];
    let pairs = p.checked_div(2).unwrap_or(0);
    let mut index = 0_usize;
    while index < p {
        let count = if index < pairs.saturating_mul(2) {
            2
        } else {
            1
        }
        .min(p.saturating_sub(index));
        let mut chains = [0_u16; 2];
        let starts = [0_u8; 2];
        let mut steps = [0_u8; 2];
        for lane in 0..count {
            let chain_index = index.saturating_add(lane);
            let chain_u16 =
                u16::try_from(chain_index).map_err(|_| Error::internal(DETAIL_RANGE))?;
            let value = slice_mut(&mut values, chain_index.saturating_mul(n), n)
                .ok_or(Error::internal(DETAIL_LENGTH))?;
            private_element(kernel, params, id, q, chain_u16, seed, value)?;
            if let Some(slot) = chains.get_mut(lane) {
                *slot = chain_u16;
            }
            if let Some(slot) = steps.get_mut(lane) {
                *slot = u8::try_from(max).unwrap_or(u8::MAX);
            }
        }
        kernel.chain_batch(
            params,
            id,
            q,
            chains.get(..count).unwrap_or(&[]),
            starts.get(..count).unwrap_or(&[]),
            steps.get(..count).unwrap_or(&[]),
            slice_mut(
                &mut values,
                index.saturating_mul(n),
                count.saturating_mul(n),
            )
            .ok_or(Error::internal(DETAIL_LENGTH))?,
        )?;
        index = index.saturating_add(count);
    }
    let q_bytes = q.to_be_bytes();
    let domain = D_PBLC.to_be_bytes();
    let mut hasher = Hasher::new(params.hash())?;
    hasher.update(id)?;
    hasher.update(&q_bytes)?;
    hasher.update(&domain)?;
    for element in 0..p {
        let value =
            slice(&values, element.saturating_mul(n), n).ok_or(Error::internal(DETAIL_LENGTH))?;
        hasher.update(value)?;
    }
    hasher.finish(out)?;
    pqcore_secret::zeroize_volatile(&mut values);
    Ok(())
}

/// Signs `message` with leaf `q`, writing the encoded LM-OTS signature.
///
/// `randomizer` is the `n`-byte `C` value required by SP 800-208 Section 6.1.
///
/// # Errors
///
/// Rejects wrong buffer lengths and propagates kernel failures.
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
pub fn sign<K: LmsKernel>(
    kernel: &K,
    params: LmOtsParams,
    ots_typecode: u32,
    id: &[u8; 16],
    q: u32,
    seed: &[u8],
    randomizer: &[u8],
    message: &[u8],
    out: &mut [u8],
) -> Result<()> {
    let n = params.n();
    let p = params.p();
    if randomizer.len() != n || out.len() != params.signature_bytes() {
        return Err(Error::invalid_length(DETAIL_LENGTH));
    }
    put(out, 0, &ots_typecode.to_be_bytes());
    put(out, 4, randomizer);
    let q_bytes = q.to_be_bytes();
    let domain = D_MESG.to_be_bytes();
    let mut digest = [0_u8; MAX_N];
    let digest_slot = digest.get_mut(..n).ok_or(Error::internal(DETAIL_LENGTH))?;
    let mut hasher = Hasher::new(params.hash())?;
    hasher.update(id)?;
    hasher.update(&q_bytes)?;
    hasher.update(&domain)?;
    hasher.update(randomizer)?;
    hasher.update(message)?;
    hasher.finish(digest_slot)?;
    let cksm = checksum(
        digest.get(..n).ok_or(Error::internal(DETAIL_LENGTH))?,
        params,
    );

    let mut chains = [0_u16; MAX_P];
    let mut starts = [0_u8; MAX_P];
    let mut steps = [0_u8; MAX_P];
    for i in 0..p {
        let a = digit(
            digest.get(..n).ok_or(Error::internal(DETAIL_LENGTH))?,
            cksm,
            i,
            params.w(),
        );
        let chain_u16 = u16::try_from(i).map_err(|_| Error::internal(DETAIL_RANGE))?;
        let value = slice_mut(
            out,
            4_usize
                .saturating_add(n)
                .saturating_add(i.saturating_mul(n)),
            n,
        )
        .ok_or(Error::internal(DETAIL_LENGTH))?;
        private_element(kernel, params, id, q, chain_u16, seed, value)?;
        if let Some(slot) = chains.get_mut(i) {
            *slot = chain_u16;
        }
        if let Some(slot) = starts.get_mut(i) {
            *slot = 0;
        }
        if let Some(slot) = steps.get_mut(i) {
            *slot = a;
        }
    }
    kernel.chain_batch(
        params,
        id,
        q,
        chains.get(..p).unwrap_or(&[]),
        starts.get(..p).unwrap_or(&[]),
        steps.get(..p).unwrap_or(&[]),
        slice_mut(out, 4_usize.saturating_add(n), p.saturating_mul(n))
            .ok_or(Error::internal(DETAIL_LENGTH))?,
    )?;
    pqcore_secret::zeroize_volatile(&mut digest);
    Ok(())
}

/// Computes the public-key candidate `Kc` from an encoded LM-OTS signature.
///
/// # Errors
///
/// Rejects a typecode mismatch or malformed signature and propagates kernel
/// failures.
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
pub fn pk_from_signature<K: LmsKernel>(
    kernel: &K,
    params: LmOtsParams,
    ots_typecode: u32,
    id: &[u8; 16],
    q: u32,
    message: &[u8],
    signature: &[u8],
    out: &mut [u8],
) -> Result<()> {
    let n = params.n();
    let p = params.p();
    if signature.len() != params.signature_bytes() || out.len() != n {
        return Err(Error::invalid_length(DETAIL_LENGTH));
    }
    if crate::util::u32_be(signature, 0) != ots_typecode {
        return Err(Error::new(
            pqcore_types::ErrorCode::AuthenticationFailed,
            DETAIL_AUTH,
        ));
    }
    let randomizer = slice(signature, 4, n).ok_or(Error::internal(DETAIL_LENGTH))?;
    let q_bytes = q.to_be_bytes();
    let domain = D_MESG.to_be_bytes();
    let mut digest = [0_u8; MAX_N];
    let mut hasher = Hasher::new(params.hash())?;
    hasher.update(id)?;
    hasher.update(&q_bytes)?;
    hasher.update(&domain)?;
    hasher.update(randomizer)?;
    hasher.update(message)?;
    hasher.finish(digest.get_mut(..n).ok_or(Error::internal(DETAIL_LENGTH))?)?;
    let cksm = checksum(
        digest.get(..n).ok_or(Error::internal(DETAIL_LENGTH))?,
        params,
    );
    let max = u32::from(max_chain(params.w()));

    let mut chains = [0_u16; MAX_P];
    let mut starts = [0_u8; MAX_P];
    let mut steps = [0_u8; MAX_P];
    let mut z = [0_u8; MAX_P * MAX_N];
    for i in 0..p {
        let a = digit(
            digest.get(..n).ok_or(Error::internal(DETAIL_LENGTH))?,
            cksm,
            i,
            params.w(),
        );
        let source = slice(
            signature,
            4_usize
                .saturating_add(n)
                .saturating_add(i.saturating_mul(n)),
            n,
        )
        .ok_or(Error::internal(DETAIL_LENGTH))?;
        let target =
            slice_mut(&mut z, i.saturating_mul(n), n).ok_or(Error::internal(DETAIL_LENGTH))?;
        target.copy_from_slice(source);
        let chain_u16 = u16::try_from(i).map_err(|_| Error::internal(DETAIL_RANGE))?;
        if let Some(slot) = chains.get_mut(i) {
            *slot = chain_u16;
        }
        if let Some(slot) = starts.get_mut(i) {
            *slot = a;
        }
        if let Some(slot) = steps.get_mut(i) {
            *slot = u8::try_from(max.saturating_sub(u32::from(a))).unwrap_or(0);
        }
    }
    kernel.chain_batch(
        params,
        id,
        q,
        chains.get(..p).unwrap_or(&[]),
        starts.get(..p).unwrap_or(&[]),
        steps.get(..p).unwrap_or(&[]),
        slice_mut(&mut z, 0, p.saturating_mul(n)).ok_or(Error::internal(DETAIL_LENGTH))?,
    )?;
    let mut hasher = Hasher::new(params.hash())?;
    hasher.update(id)?;
    hasher.update(&q_bytes)?;
    hasher.update(&D_PBLC.to_be_bytes())?;
    for element in 0..p {
        hasher.update(
            slice(&z, element.saturating_mul(n), n).ok_or(Error::internal(DETAIL_LENGTH))?,
        )?;
    }
    hasher.finish(out)?;
    pqcore_secret::zeroize_volatile(&mut digest);
    pqcore_secret::zeroize_volatile(&mut z);
    Ok(())
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::{checksum, coef, digit, ots_public_key, pk_from_signature, sign};
    use crate::kernel::{LmsKernel, PortableLmsKernel};
    use crate::params::{LmOtsParams, LmsHash};

    #[test]
    fn coefficients_are_big_endian_nibbles() {
        // 0x1234: 1, 2, 3, 4 in base 16.
        let bytes = [0x12_u8, 0x34];
        assert_eq!(coef(&bytes, 0, 4), 1);
        assert_eq!(coef(&bytes, 1, 4), 2);
        assert_eq!(coef(&bytes, 2, 4), 3);
        assert_eq!(coef(&bytes, 3, 4), 4);
        // The first bit is the most significant bit.
        assert_eq!(coef(&bytes, 0, 1), 0);
        assert_eq!(coef(&bytes, 3, 1), 1);
    }

    #[test]
    fn checksum_matches_a_direct_sum() {
        let params = LmOtsParams::new(LmsHash::Sha256, 4);
        let q = [0xAB_u8; 32];
        let mut sum = 0_u32;
        for i in 0..(32 * 8 / 4) {
            sum = sum.wrapping_add(15_u32.wrapping_sub(u32::from(coef(&q, i, 4))));
        }
        assert_eq!(u32::from(checksum(&q, params)), sum << params.ls());
    }

    #[test]
    fn digit_reads_the_checksum_after_q() {
        let q = [0xFF_u8; 32];
        let cksm = 0x1234_u16;
        assert_eq!(digit(&q, cksm, 0, 8), 0xFF);
        assert_eq!(digit(&q, cksm, 32, 8), 0x12);
        assert_eq!(digit(&q, cksm, 33, 8), 0x34);
    }

    #[test]
    fn sign_and_recover_public_key() {
        let kernel = PortableLmsKernel::new();
        let params = LmOtsParams::new(LmsHash::Sha256, 4);
        let id = [3_u8; 16];
        let seed = [5_u8; 32];
        let randomizer = [9_u8; 32];
        let message = b"lmots roundtrip";
        let mut public_key = [0_u8; 32];
        assert!(ots_public_key(&kernel, params, &id, 7, &seed, &mut public_key).is_ok());
        let mut signature = [0_u8; 2180];
        assert!(
            sign(
                &kernel,
                params,
                3,
                &id,
                7,
                &seed,
                &randomizer,
                message,
                &mut signature,
            )
            .is_ok()
        );
        let mut recovered = [0_u8; 32];
        assert!(
            pk_from_signature(
                &kernel,
                params,
                3,
                &id,
                7,
                message,
                &signature,
                &mut recovered
            )
            .is_ok()
        );
        assert_eq!(public_key, recovered);
        signature[100] ^= 1;
        assert!(
            pk_from_signature(
                &kernel,
                params,
                3,
                &id,
                7,
                message,
                &signature,
                &mut recovered
            )
            .is_ok()
        );
        assert_ne!(public_key, recovered);
    }

    #[test]
    #[allow(clippy::indexing_slicing)]
    fn every_hash_and_width_roundtrips() {
        let kernel = PortableLmsKernel::new();
        for hash in LmsHash::ALL {
            for w in [1_u32, 2, 4, 8] {
                let params = LmOtsParams::new(hash, w);
                let n = params.n();
                let id = [1_u8; 16];
                let seed = [2_u8; 32];
                let mut public_key = [0_u8; 32];
                assert!(
                    ots_public_key(&kernel, params, &id, 0, &seed, &mut public_key[..n]).is_ok()
                );
                let mut signature = [0_u8; 8516];
                let signature_slot = signature
                    .get_mut(..params.signature_bytes())
                    .unwrap_or(&mut []);
                assert!(
                    sign(
                        &kernel,
                        params,
                        1,
                        &id,
                        0,
                        &seed,
                        &[3_u8; 32][..n],
                        b"m",
                        signature_slot,
                    )
                    .is_ok()
                );
                let mut recovered = [0_u8; 32];
                assert!(
                    pk_from_signature(
                        &kernel,
                        params,
                        1,
                        &id,
                        0,
                        b"m",
                        &signature[..params.signature_bytes()],
                        &mut recovered[..n],
                    )
                    .is_ok()
                );
                assert_eq!(public_key[..n], recovered[..n]);
            }
        }
    }

    #[test]
    fn kernel_hash_matches_hash_parts() {
        let kernel = PortableLmsKernel::new();
        let params = LmOtsParams::new(LmsHash::Shake256_192, 8);
        let mut out = [0_u8; 24];
        assert!(kernel.hash(params, &[b"a", b"b"], &mut out).is_ok());
        let mut expected = [0_u8; 24];
        assert!(crate::hash::hash_parts(params.hash(), &[b"a", b"b"], &mut expected).is_ok());
        assert_eq!(out, expected);
    }
}
