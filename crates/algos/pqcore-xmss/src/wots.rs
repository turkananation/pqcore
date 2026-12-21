//! WOTS+ for XMSS (RFC 8391 Section 3.1).
//!
//! `w = 16`, `len_1 = 2n`, `len_2 = 3`, so `len = 67` for `n = 32` and 51 for
//! `n = 24`. Private elements are `PRFkeygen(S_XMSS, SEED || ADRS)` as required
//! by SP 800-208 Section 6.2.

use pqcore_types::error::{Error, Result};

use crate::address::Address;
use crate::hash::{MAX_N, f, prf, prf_keygen};
use crate::params::{WotspParams, XmssHash};
use crate::util::{slice, slice_mut};

/// Largest `len`.
pub const MAX_LEN: usize = 67;
/// Largest chain value `w - 1`.
pub const MAX_CHAIN: u32 = 15;

const DETAIL_LENGTH: u32 = 0x0310;
const DETAIL_RANGE: u32 = 0x0311;

/// Converts bytes to base-16 digits (RFC 8391 Algorithm 1 for `w = 16`).
pub fn base_w(input: &[u8], out: &mut [u8]) {
    let mut index = 0_usize;
    for byte in input {
        for digit in [byte.wrapping_shr(4), byte & 0x0F] {
            if let Some(slot) = out.get_mut(index) {
                *slot = digit;
            }
            index = index.wrapping_add(1);
        }
    }
}

/// Computes the `len` WOTS+ message digits of an `n`-byte message digest.
///
/// # Errors
///
/// Rejects a message or output of the wrong length.
pub fn message_digits(wots: WotspParams, message: &[u8], out: &mut [u8]) -> Result<()> {
    let len = wots.len();
    let len1 = wots.len1();
    let len2 = wots.len2();
    if message.len() != wots.n() || out.len() != len {
        return Err(Error::invalid_length(DETAIL_LENGTH));
    }
    let head = out.get_mut(..len1).ok_or(Error::internal(DETAIL_LENGTH))?;
    base_w(message, head);
    let mut csum = 0_u32;
    for digit in head {
        csum = csum.wrapping_add(MAX_CHAIN.wrapping_sub(u32::from(*digit)));
    }
    // 8 - ((len_2 * lg(w)) % 8) = 4 for len_2 = 3, w = 16.
    let shift = 8_u32.wrapping_sub(u32::try_from(wots.len2().wrapping_mul(4) % 8).unwrap_or(0));
    let shifted = csum.wrapping_shl(shift);
    let checksum_bytes = shifted.to_be_bytes();
    let len2_bytes = wots
        .len2()
        .wrapping_mul(4)
        .saturating_add(7)
        .wrapping_div(8);
    let tail = out.get_mut(len1..).ok_or(Error::internal(DETAIL_LENGTH))?;
    base_w(
        checksum_bytes
            .get(checksum_bytes.len().saturating_sub(len2_bytes)..)
            .ok_or(Error::internal(DETAIL_LENGTH))?,
        tail,
    );
    let _ = len2;
    Ok(())
}

/// One WOTS+ chain step batch, in place.
///
/// # Errors
///
/// Rejects out-of-range chain positions or wrong lengths.
pub fn chain(
    hash: XmssHash,
    mut address: Address,
    value: &mut [u8],
    start: u32,
    steps: u32,
    seed: &[u8],
) -> Result<()> {
    let n = hash.n();
    if value.len() != n || seed.len() != n {
        return Err(Error::invalid_length(DETAIL_LENGTH));
    }
    let end = start
        .checked_add(steps)
        .ok_or(Error::out_of_range(DETAIL_RANGE))?;
    if end > MAX_CHAIN {
        return Err(Error::out_of_range(DETAIL_RANGE));
    }
    let mut key = [0_u8; MAX_N];
    let mut mask = [0_u8; MAX_N];
    let mut tmp = [0_u8; MAX_N];
    let mut position = start;
    while position < end {
        address.set_hash_address(position);
        address.set_key_and_mask(0);
        let address_bytes = address.to_bytes();
        prf(
            hash,
            seed,
            &address_bytes,
            key.get_mut(..n).ok_or(Error::internal(DETAIL_LENGTH))?,
        )?;
        address.set_key_and_mask(1);
        let address_bytes = address.to_bytes();
        prf(
            hash,
            seed,
            &address_bytes,
            mask.get_mut(..n).ok_or(Error::internal(DETAIL_LENGTH))?,
        )?;
        {
            let tmp = tmp.get_mut(..n).ok_or(Error::internal(DETAIL_LENGTH))?;
            for ((slot, value), mask) in tmp.iter_mut().zip(value.iter()).zip(mask.iter()) {
                *slot = value ^ mask;
            }
        }
        f(
            hash,
            key.get(..n).ok_or(Error::internal(DETAIL_LENGTH))?,
            tmp.get(..n).ok_or(Error::internal(DETAIL_LENGTH))?,
            value,
        )?;
        position = position.wrapping_add(1);
    }
    pqcore_secret::zeroize_volatile(&mut key);
    pqcore_secret::zeroize_volatile(&mut mask);
    pqcore_secret::zeroize_volatile(&mut tmp);
    Ok(())
}

/// Derives one WOTS+ private element.
///
/// # Errors
///
/// Rejects wrong lengths and propagates hash failures.
pub fn private_element(
    hash: XmssHash,
    key: &[u8],
    seed: &[u8],
    mut address: Address,
    chain_index: u32,
    out: &mut [u8],
) -> Result<()> {
    address.set_chain_address(chain_index);
    address.set_hash_address(0);
    address.set_key_and_mask(0);
    let address_bytes = address.to_bytes();
    prf_keygen(hash, key, seed, &address_bytes, out)
}

/// Generates a WOTS+ public key.
///
/// # Errors
///
/// Rejects wrong lengths and propagates hash failures.
pub fn pk_gen(
    wots: WotspParams,
    s_xmss: &[u8],
    seed: &[u8],
    address: Address,
    out: &mut [u8],
) -> Result<()> {
    let n = wots.n();
    let len = wots.len();
    if out.len() != len.saturating_mul(n) {
        return Err(Error::invalid_length(DETAIL_LENGTH));
    }
    let hash = wots.hash();
    let mut base = address;
    for i in 0..len {
        let chain_index = u32::try_from(i).map_err(|_| Error::internal(DETAIL_RANGE))?;
        let element =
            slice_mut(out, i.saturating_mul(n), n).ok_or(Error::internal(DETAIL_LENGTH))?;
        private_element(hash, s_xmss, seed, base, chain_index, element)?;
        base.set_chain_address(chain_index);
        chain(hash, base, element, 0, MAX_CHAIN, seed)?;
    }
    Ok(())
}

/// Generates a WOTS+ signature over an `n`-byte message digest.
///
/// # Errors
///
/// Rejects wrong lengths and propagates hash failures.
pub fn sign(
    wots: WotspParams,
    s_xmss: &[u8],
    seed: &[u8],
    address: Address,
    message: &[u8],
    out: &mut [u8],
) -> Result<()> {
    let n = wots.n();
    let len = wots.len();
    if out.len() != len.saturating_mul(n) {
        return Err(Error::invalid_length(DETAIL_LENGTH));
    }
    let hash = wots.hash();
    let mut digits = [0_u8; MAX_LEN];
    message_digits(
        wots,
        message,
        digits
            .get_mut(..len)
            .ok_or(Error::internal(DETAIL_LENGTH))?,
    )?;
    let mut base = address;
    for i in 0..len {
        let chain_index = u32::try_from(i).map_err(|_| Error::internal(DETAIL_RANGE))?;
        let element =
            slice_mut(out, i.saturating_mul(n), n).ok_or(Error::internal(DETAIL_LENGTH))?;
        private_element(hash, s_xmss, seed, base, chain_index, element)?;
        base.set_chain_address(chain_index);
        let steps = u32::from(digits.get(i).copied().unwrap_or(0));
        chain(hash, base, element, 0, steps, seed)?;
    }
    pqcore_secret::zeroize_volatile(
        digits
            .get_mut(..len)
            .ok_or(Error::internal(DETAIL_LENGTH))?,
    );
    Ok(())
}

/// Recovers a WOTS+ public key from a signature.
///
/// # Errors
///
/// Rejects wrong lengths and propagates hash failures.
pub fn pk_from_sig(
    wots: WotspParams,
    seed: &[u8],
    address: Address,
    message: &[u8],
    signature: &[u8],
    out: &mut [u8],
) -> Result<()> {
    let n = wots.n();
    let len = wots.len();
    if signature.len() != len.saturating_mul(n) || out.len() != signature.len() {
        return Err(Error::invalid_length(DETAIL_LENGTH));
    }
    let hash = wots.hash();
    let mut digits = [0_u8; MAX_LEN];
    message_digits(
        wots,
        message,
        digits
            .get_mut(..len)
            .ok_or(Error::internal(DETAIL_LENGTH))?,
    )?;
    let mut base = address;
    for i in 0..len {
        let chain_index = u32::try_from(i).map_err(|_| Error::internal(DETAIL_RANGE))?;
        let source =
            slice(signature, i.saturating_mul(n), n).ok_or(Error::internal(DETAIL_LENGTH))?;
        let target =
            slice_mut(out, i.saturating_mul(n), n).ok_or(Error::internal(DETAIL_LENGTH))?;
        target.copy_from_slice(source);
        base.set_chain_address(chain_index);
        let start = u32::from(digits.get(i).copied().unwrap_or(0));
        chain(
            hash,
            base,
            target,
            start,
            MAX_CHAIN.wrapping_sub(start),
            seed,
        )?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{MAX_LEN, base_w, chain, message_digits, pk_from_sig, pk_gen, sign};
    use crate::address::{Address, AddressType};
    use crate::params::{WotspParams, XmssHash};

    #[test]
    fn base_w_splits_nibbles() {
        let mut out = [0_u8; 4];
        base_w(&[0x12, 0xAB], &mut out);
        assert_eq!(out, [1, 2, 0xA, 0xB]);
    }

    #[test]
    #[allow(clippy::indexing_slicing)]
    fn digits_are_stable_and_checksum_tail_is_nonzero_for_zero_message() {
        let wots = WotspParams::new(XmssHash::Sha2_256);
        let mut digits = [0_u8; MAX_LEN];
        let len = wots.len();
        assert!(message_digits(wots, &[0_u8; 32], &mut digits[..len]).is_ok());
        assert!(digits[..wots.len1()].iter().all(|digit| *digit == 0));
        assert_eq!(&digits[wots.len1()..], &[3, 12, 0]);
        // The all-ones digest has checksum zero, so the tail is zero too.
        let mut ones = [0_u8; MAX_LEN];
        assert!(message_digits(wots, &[0xFF_u8; 32], &mut ones[..len]).is_ok());
        assert!(ones[..wots.len1()].iter().all(|digit| *digit == 15));
        assert!(ones[wots.len1()..len].iter().all(|digit| *digit == 0));
    }

    #[test]
    #[allow(clippy::indexing_slicing)]
    fn wots_roundtrip_for_every_hash() {
        for hash in XmssHash::ALL {
            let wots = WotspParams::new(hash);
            let n = wots.n();
            let len = wots.len();
            let seed = [7_u8; 32];
            let s_xmss = [9_u8; 32];
            let mut address = Address::new();
            address.set_type(AddressType::Ots);
            address.set_tree(3);
            let mut pk = [0_u8; MAX_LEN * 32];
            assert!(pk_gen(wots, &s_xmss[..n], &seed[..n], address, &mut pk[..len * n]).is_ok());
            let message = [0x5A_u8; 32];
            let mut signature = [0_u8; MAX_LEN * 32];
            assert!(
                sign(
                    wots,
                    &s_xmss[..n],
                    &seed[..n],
                    address,
                    &message[..n],
                    &mut signature[..len * n],
                )
                .is_ok()
            );
            let mut recovered = [0_u8; MAX_LEN * 32];
            assert!(
                pk_from_sig(
                    wots,
                    &seed[..n],
                    address,
                    &message[..n],
                    &signature[..len * n],
                    &mut recovered[..len * n],
                )
                .is_ok()
            );
            assert_eq!(pk[..len * n], recovered[..len * n]);
        }
    }

    #[test]
    fn chain_range_is_checked() {
        let mut value = [0_u8; 32];
        assert!(
            chain(
                XmssHash::Sha2_256,
                Address::new(),
                &mut value,
                14,
                2,
                &[0_u8; 32]
            )
            .is_err()
        );
        assert!(
            chain(
                XmssHash::Sha2_256,
                Address::new(),
                &mut value,
                0,
                15,
                &[0_u8; 32]
            )
            .is_ok()
        );
    }
}
