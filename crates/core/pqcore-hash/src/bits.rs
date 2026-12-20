//! Bit-oriented FIPS 202 sponge.
//!
//! [`crate::KeccakSponge`] is the byte-oriented production path. This module
//! adds the full bit-string interface FIPS 202 defines, used for conformance
//! vectors with messages whose length is not a multiple of eight.
//!
//! Bit ordering follows FIPS 202: bit `i` of a message is bit `i mod 8`
//! (least significant first) of byte `i div 8`, and the same convention is
//! used for output. This matches the byte-oriented sponge for byte-aligned
//! inputs.

use pqcore_secret::zeroize_volatile_u64;
use pqcore_types::error::{Error, Result};

use crate::keccak::{State, keccak_f1600, valid_rate};

const DETAIL_RATE: u32 = 0x0211;
const DETAIL_STATE: u32 = 0x0212;
const DETAIL_LENGTH: u32 = 0x0213;
const DETAIL_DOMAIN: u32 = 0x0214;
const LANE_BITS: usize = 64;

/// A sponge that absorbs and squeezes arbitrary bit strings.
pub struct BitSponge {
    state: State,
    rate_bits: usize,
    position: usize,
    domain: u8,
    domain_bits: u32,
    squeezing: bool,
}

impl BitSponge {
    /// Creates a bit-oriented sponge.
    ///
    /// `rate` is in bytes (a nonzero multiple of eight, at most
    /// [`crate::keccak::MAX_RATE_BYTES`]). `domain` holds the domain-separation and first
    /// padding bits in least-significant-first order, and `domain_bits` says
    /// how many of them are used (FIPS 202 uses 3 for SHA-3 and 5 for SHAKE,
    /// including the leading `pad10*1` bit).
    ///
    /// # Errors
    ///
    /// Rejects an invalid rate or a domain length outside `1..=8`.
    pub fn new(rate: usize, domain: u8, domain_bits: u32) -> Result<Self> {
        if !valid_rate(rate) {
            return Err(Error::invalid_argument(DETAIL_RATE));
        }
        if domain_bits == 0 || domain_bits > 8 {
            return Err(Error::invalid_argument(DETAIL_DOMAIN));
        }
        let rate_bits = rate.checked_mul(8).ok_or(Error::overflow(DETAIL_RATE))?;
        Ok(Self {
            state: [0_u64; crate::keccak::STATE_LANES],
            rate_bits,
            position: 0,
            domain,
            domain_bits,
            squeezing: false,
        })
    }

    /// Returns the rate in bits.
    pub const fn rate_bits(&self) -> usize {
        self.rate_bits
    }

    /// Returns the current position in bits within the rate block.
    pub const fn position_bits(&self) -> usize {
        self.position
    }

    /// Returns `true` once finalization has started squeezing.
    pub const fn is_squeezing(&self) -> bool {
        self.squeezing
    }

    /// Absorbs the first `bit_length` bits of `data`.
    ///
    /// Bit `i` is bit `i mod 8` of byte `i div 8`, least significant first.
    /// Remaining bits of the last byte are ignored.
    ///
    /// # Errors
    ///
    /// Rejects `bit_length` above `data.len() * 8` and calls after
    /// finalization.
    pub fn absorb_bits(&mut self, data: &[u8], bit_length: usize) -> Result<()> {
        if self.squeezing {
            return Err(Error::invalid_state(DETAIL_STATE));
        }
        let available = data
            .len()
            .checked_mul(8)
            .ok_or(Error::overflow(DETAIL_LENGTH))?;
        if bit_length > available {
            return Err(Error::invalid_length(DETAIL_LENGTH));
        }
        for index in 0..bit_length {
            let bit = message_bit(data, index)?;
            self.absorb_one(bit)?;
        }
        Ok(())
    }

    /// Applies domain separation and `pad10*1`, then switches to squeezing.
    ///
    /// # Errors
    ///
    /// Rejects a second finalization.
    pub fn finalize(&mut self) -> Result<()> {
        if self.squeezing {
            return Err(Error::invalid_state(DETAIL_STATE));
        }
        for index in 0..self.domain_bits {
            let bit = (self.domain >> index) & 1;
            self.absorb_one(bit)?;
        }
        let final_position = self.rate_bits.wrapping_sub(1);
        self.xor_at(final_position, 1)?;
        self.permute();
        self.position = 0;
        self.squeezing = true;
        Ok(())
    }

    /// Squeezes the first `bit_length` bits of output into `out`.
    ///
    /// Bit `i` is written to bit `i mod 8` of byte `i div 8`, least
    /// significant first. Bits beyond `bit_length` in the last byte are left
    /// unchanged.
    ///
    /// # Errors
    ///
    /// Rejects `bit_length` above `out.len() * 8` and calls before
    /// finalization.
    pub fn squeeze_bits(&mut self, out: &mut [u8], bit_length: usize) -> Result<()> {
        if !self.squeezing {
            return Err(Error::invalid_state(DETAIL_STATE));
        }
        let available = out
            .len()
            .checked_mul(8)
            .ok_or(Error::overflow(DETAIL_LENGTH))?;
        if bit_length > available {
            return Err(Error::invalid_length(DETAIL_LENGTH));
        }
        for index in 0..bit_length {
            if self.position == self.rate_bits {
                self.permute();
                self.position = 0;
            }
            let bit = self.output_bit(self.position)?;
            write_bit(out, index, bit)?;
            self.position = self.position.wrapping_add(1);
        }
        Ok(())
    }

    fn absorb_one(&mut self, bit: u8) -> Result<()> {
        if self.position >= self.rate_bits {
            return Err(Error::internal(DETAIL_STATE));
        }
        self.xor_at(self.position, bit)?;
        self.position = self.position.wrapping_add(1);
        if self.position == self.rate_bits {
            self.permute();
            self.position = 0;
        }
        Ok(())
    }

    fn xor_at(&mut self, position: usize, bit: u8) -> Result<()> {
        if position >= self.rate_bits {
            return Err(Error::internal(DETAIL_STATE));
        }
        let lane_index = position.wrapping_div(LANE_BITS);
        let lane_bit = u32::try_from(position.wrapping_rem(LANE_BITS))
            .map_err(|_| Error::internal(DETAIL_STATE))?;
        let lane = self
            .state
            .get_mut(lane_index)
            .ok_or(Error::internal(DETAIL_STATE))?;
        let value = u64::from(bit)
            .checked_shl(lane_bit)
            .ok_or(Error::internal(DETAIL_STATE))?;
        *lane ^= value;
        Ok(())
    }

    fn output_bit(&self, position: usize) -> Result<u8> {
        if position >= self.rate_bits {
            return Err(Error::internal(DETAIL_STATE));
        }
        let lane_index = position.wrapping_div(LANE_BITS);
        let lane_bit = u32::try_from(position.wrapping_rem(LANE_BITS))
            .map_err(|_| Error::internal(DETAIL_STATE))?;
        let lane = self
            .state
            .get(lane_index)
            .copied()
            .ok_or(Error::internal(DETAIL_STATE))?;
        Ok(u8::try_from(lane.wrapping_shr(lane_bit) & 1).unwrap_or(0))
    }

    fn permute(&mut self) {
        keccak_f1600(&mut self.state);
    }
}

impl Drop for BitSponge {
    fn drop(&mut self) {
        zeroize_volatile_u64(&mut self.state);
    }
}

fn message_bit(data: &[u8], index: usize) -> Result<u8> {
    let byte = data
        .get(index.wrapping_div(8))
        .copied()
        .ok_or(Error::invalid_length(DETAIL_LENGTH))?;
    let shift = u32::try_from(index.wrapping_rem(8)).map_err(|_| Error::internal(DETAIL_LENGTH))?;
    Ok((byte.wrapping_shr(shift)) & 1)
}

fn write_bit(out: &mut [u8], index: usize, bit: u8) -> Result<()> {
    let slot = out
        .get_mut(index.wrapping_div(8))
        .ok_or(Error::invalid_length(DETAIL_LENGTH))?;
    let shift = u32::try_from(index.wrapping_rem(8)).map_err(|_| Error::internal(DETAIL_LENGTH))?;
    let mask = 1_u8
        .checked_shl(shift)
        .ok_or(Error::internal(DETAIL_LENGTH))?;
    *slot = (*slot & !mask) | (bit.wrapping_shl(shift) & mask);
    Ok(())
}
