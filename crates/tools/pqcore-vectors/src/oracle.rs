//! Independent FIPS 202 oracle for host-only differential tests.
//!
//! This is a deliberately separate transcription of the FIPS 202 pseudocode
//! (iterative rho/pi lane walk instead of lookup tables). It is not part of
//! the cryptographic boundary and never ships to a device.

use pqcore_types::error::{Error, Result};

const DETAIL_ORACLE: u32 = 0x0301;

const RC: [u64; 24] = [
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

type OracleState = [u64; 25];

fn idx(x: usize, y: usize) -> usize {
    x.wrapping_add(5_usize.wrapping_mul(y))
}

fn get(state: &OracleState, index: usize) -> u64 {
    state.get(index).copied().unwrap_or_default()
}

fn set(state: &mut OracleState, index: usize, value: u64) {
    if let Some(slot) = state.get_mut(index) {
        *slot = value;
    }
}

fn theta(state: &mut OracleState) {
    let mut columns = [0_u64; 5];
    for x in 0..5_usize {
        let value = get(state, idx(x, 0))
            ^ get(state, idx(x, 1))
            ^ get(state, idx(x, 2))
            ^ get(state, idx(x, 3))
            ^ get(state, idx(x, 4));
        if let Some(slot) = columns.get_mut(x) {
            *slot = value;
        }
    }
    for x in 0..5_usize {
        let previous = columns
            .get(x.wrapping_add(4).wrapping_rem(5))
            .copied()
            .unwrap_or_default();
        let next = columns
            .get(x.wrapping_add(1).wrapping_rem(5))
            .copied()
            .unwrap_or_default()
            .rotate_left(1);
        let delta = previous ^ next;
        for y in 0..5_usize {
            let position = idx(x, y);
            set(state, position, get(state, position) ^ delta);
        }
    }
}

fn rho_pi(state: &OracleState) -> OracleState {
    let mut out = [0_u64; 25];
    set(&mut out, 0, get(state, 0));
    let mut x = 1_usize;
    let mut y = 0_usize;
    for step in 0..24_u32 {
        let triangular = step
            .wrapping_add(1)
            .wrapping_mul(step.wrapping_add(2))
            .wrapping_div(2);
        let rotation = triangular.wrapping_rem(64);
        let source = idx(x, y);
        let destination_x = y;
        let destination_y = x
            .wrapping_mul(2)
            .wrapping_add(y.wrapping_mul(3))
            .wrapping_rem(5);
        set(
            &mut out,
            idx(destination_x, destination_y),
            get(state, source).rotate_left(rotation),
        );
        x = destination_x;
        y = destination_y;
    }
    out
}

fn chi(state: &OracleState) -> OracleState {
    let mut out = [0_u64; 25];
    for y in 0..5_usize {
        for x in 0..5_usize {
            let current = get(state, idx(x, y));
            let next = get(state, idx(x.wrapping_add(1).wrapping_rem(5), y));
            let next_next = get(state, idx(x.wrapping_add(2).wrapping_rem(5), y));
            set(&mut out, idx(x, y), current ^ ((!next) & next_next));
        }
    }
    out
}

fn permute(state: &mut OracleState) {
    for round in 0..24_u32 {
        theta(state);
        let moved = rho_pi(state);
        let mixed = chi(&moved);
        let constant = RC.get(usize::try_from(round).unwrap_or_default()).copied();
        let mut next = mixed;
        if let Some(value) = constant {
            let first = get(&next, 0) ^ value;
            set(&mut next, 0, first);
        }
        *state = next;
    }
}

fn xor_byte(state: &mut OracleState, position: usize, value: u8) {
    let lane = position.wrapping_div(8);
    let shift = position.wrapping_rem(8).wrapping_mul(8);
    if let Some(bits) = u32::try_from(shift)
        .ok()
        .and_then(|s| u64::from(value).checked_shl(s))
    {
        set(state, lane, get(state, lane) ^ bits);
    }
}

fn read_byte(state: &OracleState, position: usize) -> u8 {
    let lane = position.wrapping_div(8);
    let shift = position.wrapping_rem(8).wrapping_mul(8);
    let value = u32::try_from(shift)
        .ok()
        .and_then(|bits| get(state, lane).checked_shr(bits))
        .unwrap_or_default();
    u8::try_from(value & 0xFF).unwrap_or_default()
}

fn xor_bit(state: &mut OracleState, position: usize, bit: u8) {
    let lane = position.wrapping_div(64);
    let shift = u32::try_from(position.wrapping_rem(64)).unwrap_or(u32::MAX);
    if let Some(bits) = u64::from(bit).checked_shl(shift) {
        set(state, lane, get(state, lane) ^ bits);
    }
}

fn read_bit(state: &OracleState, position: usize) -> u8 {
    let lane = position.wrapping_div(64);
    let shift = u32::try_from(position.wrapping_rem(64)).unwrap_or(u32::MAX);
    let value = get(state, lane).checked_shr(shift).unwrap_or_default();
    u8::try_from(value & 1).unwrap_or_default()
}

fn write_bit(out: &mut [u8], position: usize, bit: u8) {
    let shift = u32::try_from(position.wrapping_rem(8)).unwrap_or(u32::MAX);
    if let Some(slot) = out.get_mut(position.wrapping_div(8))
        && let Some(mask) = 1_u8.checked_shl(shift)
    {
        *slot = (*slot & !mask) | (bit.wrapping_shl(shift) & mask);
    }
}

fn parameters(function: &str) -> Option<(usize, u8)> {
    match function {
        "SHA3-224" => Some((144, 0x06)),
        "SHA3-256" => Some((136, 0x06)),
        "SHA3-384" => Some((104, 0x06)),
        "SHA3-512" => Some((72, 0x06)),
        "SHAKE128" => Some((168, 0x1F)),
        "SHAKE256" => Some((136, 0x1F)),
        _ => None,
    }
}

/// Computes a FIPS 202 hash or SHAKE output with the independent oracle.
///
/// # Errors
///
/// Returns an error for an unknown function or missing parameters.
pub(crate) fn oracle_fips202(function: &str, message: &[u8], out_length: usize) -> Result<Vec<u8>> {
    let (rate, domain) = parameters(function).ok_or(Error::internal(DETAIL_ORACLE))?;
    let mut state = [0_u64; 25];
    let mut position = 0_usize;
    for byte in message {
        xor_byte(&mut state, position, *byte);
        position = position.wrapping_add(1);
        if position == rate {
            permute(&mut state);
            position = 0;
        }
    }
    xor_byte(&mut state, position, domain);
    xor_byte(&mut state, rate.wrapping_sub(1), 0x80);
    permute(&mut state);
    let mut out = Vec::with_capacity(out_length);
    let mut produced = 0_usize;
    while produced < out_length {
        let remaining = out_length.wrapping_sub(produced);
        let take = remaining.min(rate);
        for offset in 0..take {
            out.push(read_byte(&state, offset));
        }
        produced = produced.wrapping_add(take);
        if produced < out_length {
            permute(&mut state);
        }
    }
    Ok(out)
}

/// Computes a FIPS 202 output for a message of `message_bits` bits.
///
/// Bits are least-significant-first within each byte, matching FIPS 202.
pub(crate) fn oracle_fips202_bits(
    function: &str,
    message: &[u8],
    message_bits: usize,
    output_bits: usize,
) -> Result<Vec<u8>> {
    let (rate, domain) = parameters(function).ok_or(Error::internal(DETAIL_ORACLE))?;
    let rate_bits = rate.checked_mul(8).ok_or(Error::internal(DETAIL_ORACLE))?;
    let available = message
        .len()
        .checked_mul(8)
        .ok_or(Error::internal(DETAIL_ORACLE))?;
    if message_bits > available {
        return Err(Error::internal(DETAIL_ORACLE));
    }
    let mut state = [0_u64; 25];
    let mut position = 0_usize;
    for index in 0..message_bits {
        let shift = u32::try_from(index.wrapping_rem(8)).unwrap_or(u32::MAX);
        let bit = message
            .get(index.wrapping_div(8))
            .copied()
            .unwrap_or_default()
            .checked_shr(shift)
            .unwrap_or_default()
            & 1;
        xor_bit(&mut state, position, bit);
        position = position.wrapping_add(1);
        if position == rate_bits {
            permute(&mut state);
            position = 0;
        }
    }
    let domain_bits = if domain == 0x06 { 3_u32 } else { 5_u32 };
    for index in 0..domain_bits {
        let bit = (domain >> index) & 1;
        xor_bit(&mut state, position, bit);
        position = position.wrapping_add(1);
        if position == rate_bits {
            permute(&mut state);
            position = 0;
        }
    }
    xor_bit(&mut state, rate_bits.wrapping_sub(1), 1);
    permute(&mut state);
    position = 0;
    let mut out = vec![0_u8; output_bits.div_ceil(8)];
    for index in 0..output_bits {
        if position == rate_bits {
            permute(&mut state);
            position = 0;
        }
        write_bit(&mut out, index, read_bit(&state, position));
        position = position.wrapping_add(1);
    }
    Ok(out)
}
