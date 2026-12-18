//! Keccak-f\[1600\], the FIPS 202 sponge, SHA3-256/512, and SHAKE128/256.
//!
//! All lane and buffer access goes through `get`/`get_mut`; all index
//! arithmetic uses explicit wrapping operations, so malformed lengths cannot
//! panic or overflow.

use pqcore_types::error::{Error, Result};
use pqcore_types::traits::{Hash, Xof};

/// Number of lanes in the Keccak state.
pub const STATE_LANES: usize = 25;
/// Keccak state: 25 lanes of 64 bits.
pub type State = [u64; STATE_LANES];

const ROUNDS: usize = 24;
/// Maximum sponge rate in bytes.
pub const MAX_RATE_BYTES: usize = 200;
const SHAKE128_RATE: usize = 168;
const SHAKE256_RATE: usize = 136;
const SHA3_256_RATE: usize = 136;
const SHA3_512_RATE: usize = 72;
const SHAKE_DOMAIN: u8 = 0x1F;
const SHA3_DOMAIN: u8 = 0x06;

const DETAIL_RATE: u32 = 0x0201;
const DETAIL_STATE: u32 = 0x0202;
const DETAIL_LENGTH: u32 = 0x0203;

const ROUND_CONSTANTS: [u64; ROUNDS] = [
    0x0000_0000_0000_0001,
    0x0000_0000_0000_8082,
    0x8000_0000_0000_808A,
    0x8000_0000_8000_8000,
    0x0000_0000_0000_808B,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8009,
    0x0000_0000_0000_008A,
    0x0000_0000_0000_0088,
    0x0000_0000_8000_8009,
    0x0000_0000_8000_000A,
    0x0000_0000_8000_808B,
    0x8000_0000_0000_008B,
    0x8000_0000_0000_8089,
    0x8000_0000_0000_8003,
    0x8000_0000_0000_8002,
    0x8000_0000_0000_0080,
    0x0000_0000_0000_800A,
    0x8000_0000_8000_000A,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8080,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8008,
];

const ROTATION: [u32; STATE_LANES] = [
    0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39, 41, 45, 15, 21, 8, 18, 2, 61, 56, 14,
];

fn lane(state: &State, index: usize) -> u64 {
    match state.get(index) {
        Some(value) => *value,
        None => 0,
    }
}

fn set_lane(state: &mut State, index: usize, value: u64) {
    if let Some(slot) = state.get_mut(index) {
        *slot = value;
    }
}

fn rotation(index: usize) -> u32 {
    match ROTATION.get(index) {
        Some(value) => *value,
        None => 0,
    }
}

fn theta(state: &mut State) {
    let mut parity = [0_u64; 5];
    for (x, slot) in parity.iter_mut().enumerate() {
        *slot = lane(state, x)
            ^ lane(state, x.wrapping_add(5_usize))
            ^ lane(state, x.wrapping_add(10_usize))
            ^ lane(state, x.wrapping_add(15_usize))
            ^ lane(state, x.wrapping_add(20_usize));
    }
    let mut delta = [0_u64; 5];
    for (x, slot) in delta.iter_mut().enumerate() {
        let previous = match parity.get(x.wrapping_add(4_usize).wrapping_rem(5_usize)) {
            Some(value) => *value,
            None => 0,
        };
        let next = match parity.get(x.wrapping_add(1_usize).wrapping_rem(5_usize)) {
            Some(value) => value.rotate_left(1),
            None => 0,
        };
        *slot = previous ^ next;
    }
    for y in 0..5_usize {
        for x in 0..5_usize {
            let index = x.wrapping_add(5_usize.wrapping_mul(y));
            let d = match delta.get(x) {
                Some(value) => *value,
                None => 0,
            };
            set_lane(state, index, lane(state, index) ^ d);
        }
    }
}

fn rho_and_pi(state: &mut State) {
    let mut permuted = [0_u64; STATE_LANES];
    for y in 0..5_usize {
        for x in 0..5_usize {
            let source = x.wrapping_add(5_usize.wrapping_mul(y));
            let destination_x = y;
            let destination_y = 2_usize
                .wrapping_mul(x)
                .wrapping_add(3_usize.wrapping_mul(y))
                .wrapping_rem(5_usize);
            let destination = destination_x.wrapping_add(5_usize.wrapping_mul(destination_y));
            let value = lane(state, source).rotate_left(rotation(source));
            set_lane(&mut permuted, destination, value);
        }
    }
    for (destination, source) in state.iter_mut().zip(permuted.iter()) {
        *destination = *source;
    }
}

fn chi(state: &mut State) {
    let mut result = [0_u64; STATE_LANES];
    for y in 0..5_usize {
        for x in 0..5_usize {
            let index = x.wrapping_add(5_usize.wrapping_mul(y));
            let next = x
                .wrapping_add(1_usize)
                .wrapping_rem(5_usize)
                .wrapping_add(5_usize.wrapping_mul(y));
            let next_next = x
                .wrapping_add(2_usize)
                .wrapping_rem(5_usize)
                .wrapping_add(5_usize.wrapping_mul(y));
            let value = lane(state, index) ^ ((!lane(state, next)) & lane(state, next_next));
            set_lane(&mut result, index, value);
        }
    }
    for (destination, source) in state.iter_mut().zip(result.iter()) {
        *destination = *source;
    }
}

fn iota(state: &mut State, round: usize) {
    if let Some(constant) = ROUND_CONSTANTS.get(round)
        && let Some(first) = state.first_mut()
    {
        *first ^= *constant;
    }
}

/// Applies all 24 Keccak-f\[1600\] rounds in place.
pub fn keccak_f1600(state: &mut State) {
    for round in 0..ROUNDS {
        theta(state);
        rho_and_pi(state);
        chi(state);
        iota(state, round);
    }
}

/// Sponge construction over Keccak-f\[1600\].
pub struct KeccakSponge {
    state: State,
    rate: usize,
    position: usize,
    domain: u8,
    squeezing: bool,
}

impl KeccakSponge {
    /// Creates a sponge with a byte rate and domain-separation suffix.
    ///
    /// # Errors
    ///
    /// Rejects a zero rate, a rate above 200, or a rate that is not a multiple
    /// of eight.
    pub fn new(rate: usize, domain: u8) -> Result<Self> {
        if rate == 0 || rate > MAX_RATE_BYTES || !rate.is_multiple_of(8) {
            return Err(Error::invalid_argument(DETAIL_RATE));
        }
        Ok(Self {
            state: [0_u64; STATE_LANES],
            rate,
            position: 0,
            domain,
            squeezing: false,
        })
    }

    /// Returns the configured byte rate.
    pub const fn rate(&self) -> usize {
        self.rate
    }

    /// Absorbs bytes while the sponge is absorbing.
    ///
    /// # Errors
    ///
    /// Rejects calls after finalization.
    pub fn absorb(&mut self, data: &[u8]) -> Result<()> {
        if self.squeezing {
            return Err(Error::invalid_state(DETAIL_STATE));
        }
        for byte in data {
            self.xor_at(self.position, *byte);
            self.position = self.position.wrapping_add(1_usize);
            if self.position == self.rate {
                self.permute();
                self.position = 0;
            }
        }
        Ok(())
    }

    /// Applies domain separation and padding, then switches to squeezing.
    ///
    /// # Errors
    ///
    /// Rejects a second finalization.
    pub fn finalize(&mut self) -> Result<()> {
        if self.squeezing {
            return Err(Error::invalid_state(DETAIL_STATE));
        }
        let suffix_position = self.position;
        let final_position = self.rate.saturating_sub(1);
        self.xor_at(suffix_position, self.domain);
        self.xor_at(final_position, 0x80);
        self.permute();
        self.position = 0;
        self.squeezing = true;
        Ok(())
    }

    /// Squeezes bytes after finalization.
    ///
    /// # Errors
    ///
    /// Rejects calls before finalization.
    pub fn squeeze(&mut self, out: &mut [u8]) -> Result<()> {
        if !self.squeezing {
            return Err(Error::invalid_state(DETAIL_STATE));
        }
        for destination in out {
            if self.position == self.rate {
                self.permute();
                self.position = 0;
            }
            let lane_index = self.position.wrapping_div(8);
            let shift = match u32::try_from(self.position.wrapping_rem(8).wrapping_mul(8)) {
                Ok(shift) => shift,
                Err(_) => return Err(Error::internal(DETAIL_LENGTH)),
            };
            let value = u8::try_from(
                lane(&self.state, lane_index)
                    .checked_shr(shift)
                    .unwrap_or(0)
                    & 0xFF,
            )
            .unwrap_or_default();
            *destination = value;
            self.position = self.position.wrapping_add(1_usize);
        }
        Ok(())
    }

    fn permute(&mut self) {
        keccak_f1600(&mut self.state);
    }

    fn xor_at(&mut self, position: usize, byte: u8) {
        if position >= self.rate {
            return;
        }
        let lane_index = position.wrapping_div(8);
        let shift = match u32::try_from(position.wrapping_rem(8).wrapping_mul(8)) {
            Ok(shift) => shift,
            Err(_) => return,
        };
        let value = match u64::from(byte).checked_shl(shift) {
            Some(value) => value,
            None => return,
        };
        if let Some(lane) = self.state.get_mut(lane_index) {
            *lane ^= value;
        }
    }
}

/// SHA3-256.
pub struct Sha3_256 {
    sponge: KeccakSponge,
}

impl Sha3_256 {
    /// Creates an empty SHA3-256 instance.
    ///
    /// # Errors
    ///
    /// Propagates sponge configuration errors.
    pub fn new() -> Result<Self> {
        Ok(Self {
            sponge: KeccakSponge::new(SHA3_256_RATE, SHA3_DOMAIN)?,
        })
    }

    /// Absorbs input.
    ///
    /// # Errors
    ///
    /// Propagates sponge state errors.
    pub fn update(&mut self, data: &[u8]) -> Result<()> {
        self.sponge.absorb(data)
    }

    /// Finalizes and returns the 32-byte digest.
    ///
    /// # Errors
    ///
    /// Propagates sponge state errors.
    pub fn digest(mut self) -> Result<[u8; 32]> {
        self.sponge.finalize()?;
        let mut out = [0_u8; 32];
        self.sponge.squeeze(&mut out)?;
        Ok(out)
    }
}

/// SHA3-512.
pub struct Sha3_512 {
    sponge: KeccakSponge,
}

impl Sha3_512 {
    /// Creates an empty SHA3-512 instance.
    ///
    /// # Errors
    ///
    /// Propagates sponge configuration errors.
    pub fn new() -> Result<Self> {
        Ok(Self {
            sponge: KeccakSponge::new(SHA3_512_RATE, SHA3_DOMAIN)?,
        })
    }

    /// Absorbs input.
    ///
    /// # Errors
    ///
    /// Propagates sponge state errors.
    pub fn update(&mut self, data: &[u8]) -> Result<()> {
        self.sponge.absorb(data)
    }

    /// Finalizes and returns the 64-byte digest.
    ///
    /// # Errors
    ///
    /// Propagates sponge state errors.
    pub fn digest(mut self) -> Result<[u8; 64]> {
        self.sponge.finalize()?;
        let mut out = [0_u8; 64];
        self.sponge.squeeze(&mut out)?;
        Ok(out)
    }
}

/// SHAKE128.
pub struct Shake128 {
    sponge: KeccakSponge,
}

impl Shake128 {
    /// Creates an empty SHAKE128 instance.
    ///
    /// # Errors
    ///
    /// Propagates sponge configuration errors.
    pub fn new() -> Result<Self> {
        Ok(Self {
            sponge: KeccakSponge::new(SHAKE128_RATE, SHAKE_DOMAIN)?,
        })
    }

    /// Absorbs input.
    ///
    /// # Errors
    ///
    /// Propagates sponge state errors.
    pub fn update(&mut self, data: &[u8]) -> Result<()> {
        self.sponge.absorb(data)
    }

    /// Finalizes and squeezes `out`.
    ///
    /// # Errors
    ///
    /// Propagates sponge state errors.
    pub fn squeeze(mut self, out: &mut [u8]) -> Result<()> {
        self.sponge.finalize()?;
        self.sponge.squeeze(out)
    }
}

/// SHAKE256.
pub struct Shake256 {
    sponge: KeccakSponge,
}

impl Shake256 {
    /// Creates an empty SHAKE256 instance.
    ///
    /// # Errors
    ///
    /// Propagates sponge configuration errors.
    pub fn new() -> Result<Self> {
        Ok(Self {
            sponge: KeccakSponge::new(SHAKE256_RATE, SHAKE_DOMAIN)?,
        })
    }

    /// Absorbs input.
    ///
    /// # Errors
    ///
    /// Propagates sponge state errors.
    pub fn update(&mut self, data: &[u8]) -> Result<()> {
        self.sponge.absorb(data)
    }

    /// Finalizes and squeezes `out`.
    ///
    /// # Errors
    ///
    /// Propagates sponge state errors.
    pub fn squeeze(mut self, out: &mut [u8]) -> Result<()> {
        self.sponge.finalize()?;
        self.sponge.squeeze(out)
    }
}

impl Hash for Sha3_256 {
    const OUTPUT_BYTES: usize = 32;

    fn hash(input: &[u8], out: &mut [u8]) -> Result<()> {
        if out.len() != Self::OUTPUT_BYTES {
            return Err(Error::invalid_length(DETAIL_LENGTH));
        }
        let mut instance = Self::new()?;
        instance.update(input)?;
        let digest = instance.digest()?;
        out.copy_from_slice(&digest);
        Ok(())
    }
}

impl Hash for Sha3_512 {
    const OUTPUT_BYTES: usize = 64;

    fn hash(input: &[u8], out: &mut [u8]) -> Result<()> {
        if out.len() != Self::OUTPUT_BYTES {
            return Err(Error::invalid_length(DETAIL_LENGTH));
        }
        let mut instance = Self::new()?;
        instance.update(input)?;
        let digest = instance.digest()?;
        out.copy_from_slice(&digest);
        Ok(())
    }
}

impl Xof for Shake128 {
    fn squeeze(input: &[u8], out: &mut [u8]) -> Result<()> {
        if out.is_empty() {
            return Err(Error::invalid_length(DETAIL_LENGTH));
        }
        let mut instance = Self::new()?;
        instance.update(input)?;
        Shake128::squeeze(instance, out)
    }
}

impl Xof for Shake256 {
    fn squeeze(input: &[u8], out: &mut [u8]) -> Result<()> {
        if out.is_empty() {
            return Err(Error::invalid_length(DETAIL_LENGTH));
        }
        let mut instance = Self::new()?;
        instance.update(input)?;
        Shake256::squeeze(instance, out)
    }
}
