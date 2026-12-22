//! Four-way SHAKE256 for the batched SLH-DSA hash calls.
//!
//! The Keccak-f\[1600\] permutation is serial within one state, so the
//! acceleration surface is four independent hashes. [`pqcore_keccak_simd`]
//! provides an x4 permutation (AVX2 on x86_64, NEON on aarch64) with a scalar
//! fallback, and this module drives a four-lane sponge over it.
//!
//! Only the tweakable `F` layout is handled: four inputs of the same shape
//! (`PK.seed || ADRS || message`) that fit in one SHAKE256 block. Anything
//! else returns `false` so the caller uses the portable per-lane hashes.

use pqcore_hash::KeccakKernel;
use pqcore_keccak_simd::SimdKeccakKernel;
use pqcore_slhdsa::address::Address;
use pqcore_types::Result;

/// Independent buffers per permutation.
const LANES: usize = 4;
/// SHAKE256 rate in bytes.
const SHAKE256_RATE: usize = 136;
/// Domain-separation byte for SHAKE.
const PAD: u8 = 0x1F;
/// Final bit of the padding block.
const FINAL: u8 = 0x80;

/// Returns whether the four-way path is compiled in for this target.
///
/// On other targets the x4 kernel falls back to scalar lane code, so the
/// per-lane hashes are used instead.
pub(crate) const fn available() -> bool {
    cfg!(any(target_arch = "x86_64", target_arch = "aarch64"))
}

fn absorb_byte(lanes: &mut [[u64; LANES]; 25], lane: usize, position: usize, byte: u8) {
    let word_index = position.wrapping_div(8);
    let shift = u32::try_from(position.wrapping_rem(8).wrapping_mul(8)).unwrap_or(0);
    if let Some(slot) = lanes
        .get_mut(word_index)
        .and_then(|vector| vector.get_mut(lane))
    {
        *slot ^= u64::from(byte) << shift;
    }
}

fn absorb(lanes: &mut [[u64; LANES]; 25], lane: usize, offset: &mut usize, part: &[u8]) {
    for byte in part {
        absorb_byte(lanes, lane, *offset, *byte);
        *offset = offset.wrapping_add(1);
    }
}

/// Four-way tweakable hash `F` for SHAKE-based parameter sets.
///
/// Returns `Ok(false)` when the inputs do not share the single-block shape and
/// the caller must fall back to the portable hashes. Every lane is hashed with
/// `SHAKE256(PK.seed || ADRS || message)`.
pub(crate) fn tweakable_f_x4(
    pk_seed: &[u8],
    addresses: [&Address; LANES],
    messages: [&[u8]; LANES],
    outputs: [&mut [u8]; LANES],
) -> Result<bool> {
    if !available() {
        return Ok(false);
    }
    let message_len = messages.first().map(|message| message.len()).unwrap_or(0);
    if messages.iter().any(|message| message.len() != message_len) {
        return Ok(false);
    }
    let output_len = outputs.first().map(|output| output.len()).unwrap_or(0);
    if output_len > SHAKE256_RATE || outputs.iter().any(|output| output.len() != output_len) {
        return Ok(false);
    }
    let total = pk_seed.len().wrapping_add(32).wrapping_add(message_len);
    if total >= SHAKE256_RATE {
        return Ok(false);
    }
    let mut lanes = [[0_u64; LANES]; 25];
    for lane in 0..LANES {
        let mut offset = 0_usize;
        absorb(&mut lanes, lane, &mut offset, pk_seed);
        let address = addresses
            .get(lane)
            .map(|address| address.as_bytes())
            .unwrap_or(&[]);
        absorb(&mut lanes, lane, &mut offset, address);
        absorb(
            &mut lanes,
            lane,
            &mut offset,
            messages.get(lane).copied().unwrap_or(&[]),
        );
        absorb(&mut lanes, lane, &mut offset, &[PAD]);
        absorb_byte(&mut lanes, lane, SHAKE256_RATE.wrapping_sub(1), FINAL);
    }
    SimdKeccakKernel::new().permute_lanes(&mut lanes)?;
    for (lane, output) in outputs.into_iter().enumerate() {
        for (index, slot) in output.iter_mut().enumerate() {
            let word = lanes
                .get(index.wrapping_div(8))
                .and_then(|vector| vector.get(lane))
                .copied()
                .unwrap_or(0);
            let bytes = word.to_le_bytes();
            *slot = bytes.get(index.wrapping_rem(8)).copied().unwrap_or(0);
        }
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::tweakable_f_x4;
    use pqcore_hash::Shake256;
    use pqcore_slhdsa::address::{Address, AddressType};

    fn portable(pk_seed: &[u8], address: &Address, message: &[u8], out: &mut [u8]) -> bool {
        let Ok(mut hasher) = Shake256::new() else {
            return false;
        };
        if hasher.update(pk_seed).is_err()
            || hasher.update(address.as_bytes()).is_err()
            || hasher.update(message).is_err()
        {
            return false;
        }
        hasher.squeeze(out).is_ok()
    }

    #[test]
    fn four_way_shake_matches_the_portable_sponge() {
        for n in [16_usize, 24, 32] {
            let pk_seed = [0x5A_u8; 32];
            let mut addresses = [Address::new(); 4];
            let mut messages = [[0_u8; 32]; 4];
            for (lane, address) in addresses.iter_mut().enumerate() {
                address.set_type_and_clear(AddressType::WotsHash);
                address.set_key_pair(u32::try_from(lane).unwrap_or(0));
                address.set_chain(u32::try_from(lane.wrapping_mul(3)).unwrap_or(0));
                address.set_hash(u32::try_from(lane.wrapping_mul(5)).unwrap_or(0));
                if let Some(message) = messages.get_mut(lane) {
                    for (index, slot) in message.iter_mut().enumerate() {
                        *slot = u8::try_from(index.wrapping_mul(7).wrapping_add(lane) & 0xFF)
                            .unwrap_or(0);
                    }
                }
            }
            let mut first = [0_u8; 32];
            let mut second = [0_u8; 32];
            let mut third = [0_u8; 32];
            let mut fourth = [0_u8; 32];
            let outputs = [
                first.get_mut(..n).unwrap_or(&mut []),
                second.get_mut(..n).unwrap_or(&mut []),
                third.get_mut(..n).unwrap_or(&mut []),
                fourth.get_mut(..n).unwrap_or(&mut []),
            ];
            let messages_ref = messages
                .each_ref()
                .map(|message| message.get(..n).unwrap_or(&[]));
            let accelerated = tweakable_f_x4(&pk_seed, addresses.each_ref(), messages_ref, outputs)
                .unwrap_or(false);
            assert!(accelerated, "n {n}");
            for (lane, got) in [first, second, third, fourth].iter().enumerate() {
                let mut want = [0_u8; 32];
                let message = messages
                    .get(lane)
                    .map(|message| message.get(..n).unwrap_or(&[]))
                    .unwrap_or(&[]);
                let hashed = addresses
                    .get(lane)
                    .map(|address| {
                        portable(
                            &pk_seed,
                            address,
                            message,
                            want.get_mut(..n).unwrap_or(&mut []),
                        )
                    })
                    .unwrap_or(false);
                assert!(hashed, "n {n} lane {lane}");
                assert_eq!(got.get(..n), want.get(..n), "n {n} lane {lane}");
            }
        }
    }
}
