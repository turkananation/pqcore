//! FIPS 205 Algorithms 5-8: WOTS+ chaining, key generation, signing, and
//! public-key recovery.

use pqcore_types::error::{Error, Result};

use crate::address::{Address, AddressType};
use crate::kernel::{SlhDsaKernel, WotsChainBatch};
use crate::params::SlhDsaParams;
use crate::util::{MAX_N, MAX_WOTS_LEN, base2b, ceil_div, slice_mut, to_bytes};

const DETAIL_LENGTH: u32 = 0x01D0;
const DETAIL_DIGITS: u32 = 0x01D1;
#[cfg(test)]
const DETAIL_RANGE: u32 = 0x01D2;

/// Returns the Winternitz parameter `w = 2^lg(w)`.
pub(crate) fn winternitz<P: SlhDsaParams>() -> u32 {
    let shift = u32::try_from(P::LG_W).unwrap_or(0);
    1_u32.checked_shl(shift).unwrap_or(0)
}

/// FIPS 205 Algorithm 5: applies `steps` hash iterations starting at `start`.
#[cfg(test)]
pub(crate) fn chain<P: SlhDsaParams, K: SlhDsaKernel + ?Sized>(
    kernel: &K,
    input: &[u8],
    start: u32,
    steps: u32,
    pk_seed: &[u8],
    address: &Address,
    out: &mut [u8],
) -> Result<()> {
    let n = P::N;
    let w = winternitz::<P>();
    if input.len() != n || pk_seed.len() != n || out.len() != n {
        return Err(Error::invalid_length(DETAIL_LENGTH));
    }
    let end = start
        .checked_add(steps)
        .ok_or(Error::out_of_range(DETAIL_RANGE))?;
    if end >= w {
        return Err(Error::out_of_range(DETAIL_RANGE));
    }
    let mut current = [0_u8; MAX_N];
    let mut next = [0_u8; MAX_N];
    current
        .get_mut(..n)
        .ok_or(Error::internal(DETAIL_LENGTH))?
        .copy_from_slice(input);
    let mut chained_address = *address;
    let mut position = start;
    while position < end {
        chained_address.set_hash(position);
        kernel.f::<P>(
            pk_seed,
            &chained_address,
            current.get(..n).ok_or(Error::internal(DETAIL_LENGTH))?,
            next.get_mut(..n).ok_or(Error::internal(DETAIL_LENGTH))?,
        )?;
        pqcore_secret::zeroize_volatile(&mut current);
        current
            .get_mut(..n)
            .ok_or(Error::internal(DETAIL_LENGTH))?
            .copy_from_slice(next.get(..n).ok_or(Error::internal(DETAIL_LENGTH))?);
        position = position.wrapping_add(1);
    }
    out.copy_from_slice(current.get(..n).ok_or(Error::internal(DETAIL_LENGTH))?);
    pqcore_secret::zeroize_volatile(&mut current);
    pqcore_secret::zeroize_volatile(&mut next);
    Ok(())
}

/// FIPS 205 Algorithm 6: computes a WOTS+ public key into `out`.
#[allow(clippy::too_many_lines)]
pub(crate) fn pk_gen<P: SlhDsaParams, K: SlhDsaKernel>(
    kernel: &K,
    sk_seed: &[u8],
    pk_seed: &[u8],
    address: &Address,
    out: &mut [u8],
) -> Result<()> {
    let n = P::N;
    let w = winternitz::<P>();
    let elements_length = P::LEN
        .checked_mul(n)
        .ok_or(Error::overflow(DETAIL_LENGTH))?;
    if sk_seed.len() != n || pk_seed.len() != n || out.len() != n {
        return Err(Error::invalid_length(DETAIL_LENGTH));
    }
    let mut elements = [0_u8; MAX_WOTS_LEN * MAX_N];
    let mut wots_address = *address;
    let key_pair = wots_address.key_pair();
    let mut secret_address = wots_address;
    secret_address.set_type_and_clear(AddressType::WotsPrf);
    secret_address.set_key_pair(key_pair);
    let mut secrets = [0_u8; MAX_WOTS_LEN * MAX_N];
    let mut chains = [0_u32; MAX_WOTS_LEN];
    let mut starts = [0_u32; MAX_WOTS_LEN];
    let mut steps = [0_u32; MAX_WOTS_LEN];
    let max = w.wrapping_sub(1);
    for index in 0..P::LEN {
        let chain_index = u32::try_from(index).unwrap_or(0);
        secret_address.set_chain(chain_index);
        kernel.prf::<P>(
            pk_seed,
            sk_seed,
            &secret_address,
            element_mut(&mut secrets, index, n).ok_or(Error::internal(DETAIL_LENGTH))?,
        )?;
        if let Some(slot) = chains.get_mut(index) {
            *slot = chain_index;
        }
        if let Some(slot) = starts.get_mut(index) {
            *slot = 0;
        }
        if let Some(slot) = steps.get_mut(index) {
            *slot = max;
        }
    }
    wots_address.set_type_and_clear(AddressType::WotsHash);
    wots_address.set_key_pair(key_pair);
    let batched = kernel.wots_chain_batch::<P>(
        pk_seed,
        &wots_address,
        &mut WotsChainBatch {
            inputs: secrets
                .get(..elements_length)
                .ok_or(Error::internal(DETAIL_LENGTH))?,
            chains: chains.get(..P::LEN).ok_or(Error::internal(DETAIL_LENGTH))?,
            starts: starts.get(..P::LEN).ok_or(Error::internal(DETAIL_LENGTH))?,
            steps: steps.get(..P::LEN).ok_or(Error::internal(DETAIL_LENGTH))?,
            outputs: elements
                .get_mut(..elements_length)
                .ok_or(Error::internal(DETAIL_LENGTH))?,
        },
    );
    pqcore_secret::zeroize_volatile(&mut secrets);
    batched?;
    let mut pk_address = *address;
    pk_address.set_type_and_clear(AddressType::WotsPk);
    pk_address.set_key_pair(key_pair);
    let result = kernel.t::<P>(
        pk_seed,
        &pk_address,
        elements
            .get(..elements_length)
            .ok_or(Error::internal(DETAIL_LENGTH))?,
        out,
    );
    pqcore_secret::zeroize_volatile(&mut elements);
    result
}

/// FIPS 205 Algorithm 7: signs an `n`-byte message into `out`.
pub(crate) fn sign<P: SlhDsaParams, K: SlhDsaKernel>(
    kernel: &K,
    message: &[u8],
    sk_seed: &[u8],
    pk_seed: &[u8],
    address: &Address,
    out: &mut [u8],
) -> Result<()> {
    let n = P::N;
    let signature_length = P::LEN
        .checked_mul(n)
        .ok_or(Error::overflow(DETAIL_LENGTH))?;
    if sk_seed.len() != n || pk_seed.len() != n || out.len() != signature_length {
        return Err(Error::invalid_length(DETAIL_LENGTH));
    }
    let mut digits = [0_u32; MAX_WOTS_LEN];
    message_digits::<P>(
        message,
        digits
            .get_mut(..P::LEN)
            .ok_or(Error::internal(DETAIL_LENGTH))?,
    )?;
    let key_pair = address.key_pair();
    let mut secrets = [0_u8; MAX_WOTS_LEN * MAX_N];
    let mut chains = [0_u32; MAX_WOTS_LEN];
    let mut starts = [0_u32; MAX_WOTS_LEN];
    let mut secret_address = *address;
    secret_address.set_type_and_clear(AddressType::WotsPrf);
    secret_address.set_key_pair(key_pair);
    for index in 0..P::LEN {
        let chain_index = u32::try_from(index).unwrap_or(0);
        secret_address.set_chain(chain_index);
        kernel.prf::<P>(
            pk_seed,
            sk_seed,
            &secret_address,
            element_mut(&mut secrets, index, n).ok_or(Error::internal(DETAIL_LENGTH))?,
        )?;
        if let Some(slot) = chains.get_mut(index) {
            *slot = chain_index;
        }
        if let Some(slot) = starts.get_mut(index) {
            *slot = 0;
        }
    }
    let mut wots_address = *address;
    wots_address.set_type_and_clear(AddressType::WotsHash);
    wots_address.set_key_pair(key_pair);
    let result = kernel.wots_chain_batch::<P>(
        pk_seed,
        &wots_address,
        &mut WotsChainBatch {
            inputs: secrets
                .get(..signature_length)
                .ok_or(Error::internal(DETAIL_LENGTH))?,
            chains: chains.get(..P::LEN).ok_or(Error::internal(DETAIL_LENGTH))?,
            starts: starts.get(..P::LEN).ok_or(Error::internal(DETAIL_LENGTH))?,
            steps: digits.get(..P::LEN).ok_or(Error::internal(DETAIL_LENGTH))?,
            outputs: out
                .get_mut(..signature_length)
                .ok_or(Error::internal(DETAIL_LENGTH))?,
        },
    );
    pqcore_secret::zeroize_volatile(&mut secrets);
    result
}

/// FIPS 205 Algorithm 8: recovers a WOTS+ public key from a signature.
#[allow(clippy::too_many_lines)]
pub(crate) fn pk_from_signature<P: SlhDsaParams, K: SlhDsaKernel>(
    kernel: &K,
    signature: &[u8],
    message: &[u8],
    pk_seed: &[u8],
    address: &Address,
    out: &mut [u8],
) -> Result<()> {
    let n = P::N;
    let w = winternitz::<P>();
    let signature_length = P::LEN
        .checked_mul(n)
        .ok_or(Error::overflow(DETAIL_LENGTH))?;
    if signature.len() != signature_length || pk_seed.len() != n || out.len() != n {
        return Err(Error::invalid_length(DETAIL_LENGTH));
    }
    let mut digits = [0_u32; MAX_WOTS_LEN];
    message_digits::<P>(
        message,
        digits
            .get_mut(..P::LEN)
            .ok_or(Error::internal(DETAIL_LENGTH))?,
    )?;
    let mut elements = [0_u8; MAX_WOTS_LEN * MAX_N];
    let mut wots_address = *address;
    let key_pair = wots_address.key_pair();
    let mut chains = [0_u32; MAX_WOTS_LEN];
    let mut starts = [0_u32; MAX_WOTS_LEN];
    let mut steps = [0_u32; MAX_WOTS_LEN];
    let max = w.wrapping_sub(1);
    for index in 0..P::LEN {
        let digit = digits.get(index).copied().unwrap_or(0);
        if let Some(slot) = chains.get_mut(index) {
            *slot = u32::try_from(index).unwrap_or(0);
        }
        if let Some(slot) = starts.get_mut(index) {
            *slot = digit;
        }
        if let Some(slot) = steps.get_mut(index) {
            *slot = max.wrapping_sub(digit);
        }
    }
    let elements_length = P::LEN
        .checked_mul(n)
        .ok_or(Error::overflow(DETAIL_LENGTH))?;
    wots_address.set_type_and_clear(AddressType::WotsHash);
    wots_address.set_key_pair(key_pair);
    kernel.wots_chain_batch::<P>(
        pk_seed,
        &wots_address,
        &mut WotsChainBatch {
            inputs: signature
                .get(..elements_length)
                .ok_or(Error::internal(DETAIL_LENGTH))?,
            chains: chains.get(..P::LEN).ok_or(Error::internal(DETAIL_LENGTH))?,
            starts: starts.get(..P::LEN).ok_or(Error::internal(DETAIL_LENGTH))?,
            steps: steps.get(..P::LEN).ok_or(Error::internal(DETAIL_LENGTH))?,
            outputs: elements
                .get_mut(..elements_length)
                .ok_or(Error::internal(DETAIL_LENGTH))?,
        },
    )?;
    let mut pk_address = *address;
    pk_address.set_type_and_clear(AddressType::WotsPk);
    pk_address.set_key_pair(key_pair);
    let result = kernel.t::<P>(
        pk_seed,
        &pk_address,
        elements
            .get(..elements_length)
            .ok_or(Error::internal(DETAIL_LENGTH))?,
        out,
    );
    pqcore_secret::zeroize_volatile(&mut elements);
    result
}

/// FIPS 205 Algorithm 8: base-`w` message digits with the checksum.
pub(crate) fn message_digits<P: SlhDsaParams>(message: &[u8], digits: &mut [u32]) -> Result<()> {
    let n = P::N;
    let lg_w = P::LG_W;
    let w = winternitz::<P>();
    if message.len() != n || digits.len() != P::LEN {
        return Err(Error::invalid_length(DETAIL_LENGTH));
    }
    let len1 = ceil_div(n.wrapping_mul(8), lg_w);
    let len2 = P::LEN.saturating_sub(len1);
    let (head, tail) = digits.split_at_mut(len1.min(digits.len()));
    if !base2b(message, lg_w, head) {
        return Err(Error::invalid_argument(DETAIL_DIGITS));
    }
    let mut checksum = 0_u32;
    for digit in head.iter() {
        checksum = checksum.wrapping_add(w.wrapping_sub(1).wrapping_sub(*digit));
    }
    let checksum_bits = len2.wrapping_mul(lg_w);
    let shift = 8_usize
        .wrapping_sub(checksum_bits.wrapping_rem(8))
        .wrapping_rem(8);
    let shifted = checksum.wrapping_shl(u32::try_from(shift).unwrap_or(0));
    let checksum_bytes_length = ceil_div(checksum_bits, 8);
    let mut checksum_bytes = [0_u8; 8];
    let width = checksum_bytes_length.min(checksum_bytes.len());
    let target = checksum_bytes
        .get_mut(..width)
        .ok_or(Error::internal(DETAIL_DIGITS))?;
    to_bytes(u64::from(shifted), target);
    if !base2b(target, lg_w, tail) {
        return Err(Error::invalid_argument(DETAIL_DIGITS));
    }
    Ok(())
}

/// Returns the `index`-th `n`-byte element of `buffer`.
pub(crate) fn element_mut(buffer: &mut [u8], index: usize, n: usize) -> Option<&mut [u8]> {
    let offset = index.checked_mul(n)?;
    slice_mut(buffer, offset, n)
}

#[cfg(test)]
mod tests {
    use super::{chain, message_digits, pk_from_signature, pk_gen, sign};
    use crate::address::{Address, AddressType};
    use crate::kernel::PortableSlhDsaKernel;
    use crate::params::{SlhDsaParams, SlhDsaSha2_128s};
    use crate::util::MAX_WOTS_LEN;
    use pqcore_types::Result;

    #[test]
    fn zero_message_digits_carry_the_checksum() -> Result<()> {
        let message = [0_u8; 16];
        let mut digits = [0_u32; MAX_WOTS_LEN];
        message_digits::<SlhDsaSha2_128s>(
            &message,
            digits.get_mut(..SlhDsaSha2_128s::LEN).unwrap_or(&mut []),
        )?;
        let all = digits.get(..SlhDsaSha2_128s::LEN).unwrap_or(&[]);
        let (head, tail) = all.split_at(32);
        assert!(head.iter().all(|digit| *digit == 0));
        // checksum = 32 * 15 = 480 = 0x1E0, shifted left by 4 into 12 bits.
        assert_eq!(tail, &[1, 14, 0]);
        Ok(())
    }

    #[test]
    fn chaining_composes() -> Result<()> {
        let hashes = PortableSlhDsaKernel::new();
        let seed = [4_u8; 16];
        let input = [9_u8; 16];
        let mut address = Address::new();
        address.set_type_and_clear(AddressType::WotsHash);
        let mut full = [0_u8; 16];
        let mut split = [0_u8; 16];
        let mut partial = [0_u8; 16];
        chain::<SlhDsaSha2_128s, _>(&hashes, &input, 0, 10, &seed, &address, &mut full)?;
        chain::<SlhDsaSha2_128s, _>(&hashes, &input, 0, 4, &seed, &address, &mut partial)?;
        chain::<SlhDsaSha2_128s, _>(&hashes, &partial, 4, 6, &seed, &address, &mut split)?;
        assert_eq!(full, split);
        Ok(())
    }

    #[test]
    fn signature_recovers_the_public_key() -> Result<()> {
        let hashes = PortableSlhDsaKernel::new();
        let sk_seed = [1_u8; 16];
        let pk_seed = [2_u8; 16];
        let message = [3_u8; 16];
        let mut address = Address::new();
        address.set_layer(0);
        address.set_key_pair(0);
        let mut pk = [0_u8; 16];
        pk_gen::<SlhDsaSha2_128s, _>(&hashes, &sk_seed, &pk_seed, &address, &mut pk)?;
        let mut signature = [0_u8; SlhDsaSha2_128s::LEN * 16];
        sign::<SlhDsaSha2_128s, _>(
            &hashes,
            &message,
            &sk_seed,
            &pk_seed,
            &address,
            &mut signature,
        )?;
        let mut recovered = [0_u8; 16];
        pk_from_signature::<SlhDsaSha2_128s, _>(
            &hashes,
            &signature,
            &message,
            &pk_seed,
            &address,
            &mut recovered,
        )?;
        assert_eq!(pk, recovered);
        Ok(())
    }
}
