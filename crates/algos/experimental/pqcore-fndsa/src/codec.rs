//! Encoding and decoding of FN-DSA keys and signatures.
//!
//! Three formats exist:
//!
//! * `modq`: values modulo 12289, 14 bits each (public key).
//! * `trim`: signed values with a fixed bit width (secret key polynomials).
//! * `comp`: variable-length signed values (signature).
//!
//! Every decoder enforces canonicality: forbidden values (`-2^(bits-1)` for
//! `trim`, `-0` for `comp`), non-zero trailing bits, and exact lengths are
//! rejected. Errors never carry secret bytes.

use pqcore_types::{Error, Result};

/// Detail value for a length error in the FN-DSA codecs.
pub const DETAIL_LENGTH: u32 = 0x0F01;
/// Detail value for a non-canonical encoding.
pub const DETAIL_ENCODING: u32 = 0x0F02;

/// Modulus.
pub const Q: u16 = 12_289;

fn byte_from_u32(value: u32) -> u8 {
    u8::try_from(value & 0xFF).unwrap_or(0)
}

/// Encodes a public-key polynomial (14 bits per coefficient).
///
/// Returns the number of bytes written.
///
/// # Errors
///
/// Rejects a coefficient outside `0..q` or an output buffer that is too short.
pub fn modq_encode(out: &mut [u8], x: &[u16]) -> Result<usize> {
    if x.iter().any(|value| *value >= Q) {
        return Err(Error::out_of_range(DETAIL_ENCODING));
    }
    let n = x.len();
    let out_len = n
        .checked_mul(14)
        .map(|value| value.wrapping_add(7) >> 3)
        .ok_or_else(|| Error::overflow(DETAIL_LENGTH))?;
    if out_len > out.len() {
        return Err(Error::invalid_length(DETAIL_LENGTH));
    }
    let mut accumulator: u32 = 0;
    let mut accumulator_len: u32 = 0;
    let mut position = 0_usize;
    for value in x {
        accumulator = accumulator.wrapping_shl(14) | u32::from(*value);
        accumulator_len = accumulator_len.wrapping_add(14);
        while accumulator_len >= 8 {
            accumulator_len = accumulator_len.wrapping_sub(8);
            if let Some(slot) = out.get_mut(position) {
                *slot = byte_from_u32(accumulator >> accumulator_len);
            }
            position = position.wrapping_add(1);
        }
    }
    if accumulator_len > 0
        && let Some(slot) = out.get_mut(position)
    {
        *slot = byte_from_u32(accumulator.wrapping_shl(8 - accumulator_len));
    }
    Ok(out_len)
}

/// Decodes a public-key polynomial.
///
/// Returns the number of bytes consumed.
///
/// # Errors
///
/// Rejects a short input, a coefficient outside `0..q`, or non-zero trailing
/// bits.
pub fn modq_decode(x: &mut [u16], input: &[u8]) -> Result<usize> {
    let n = x.len();
    let in_len = n
        .checked_mul(14)
        .map(|value| value.wrapping_add(7) >> 3)
        .ok_or_else(|| Error::overflow(DETAIL_LENGTH))?;
    if in_len > input.len() {
        return Err(Error::invalid_length(DETAIL_LENGTH));
    }
    let mut accumulator: u32 = 0;
    let mut accumulator_len: u32 = 0;
    let mut read = 0_usize;
    let mut written = 0_usize;
    while written < n {
        let byte = input.get(read).copied().unwrap_or(0);
        read = read.wrapping_add(1);
        accumulator = accumulator.wrapping_shl(8) | u32::from(byte);
        accumulator_len = accumulator_len.wrapping_add(8);
        if accumulator_len >= 14 {
            accumulator_len = accumulator_len.wrapping_sub(14);
            let value = u16::try_from((accumulator >> accumulator_len) & 0x3FFF).unwrap_or(0);
            if value >= Q {
                return Err(Error::out_of_range(DETAIL_ENCODING));
            }
            if let Some(slot) = x.get_mut(written) {
                *slot = value;
            }
            written = written.wrapping_add(1);
        }
    }
    let mask = 1_u32
        .checked_shl(accumulator_len)
        .map(|value| value.wrapping_sub(1))
        .unwrap_or(0);
    if accumulator & mask != 0 {
        return Err(Error::invalid_argument(DETAIL_ENCODING));
    }
    Ok(in_len)
}

/// Encodes signed 8-bit values with a fixed bit width.
///
/// Returns the number of bytes written.
///
/// # Errors
///
/// Rejects a value outside `-2^(bits-1)+1 ..= 2^(bits-1)-1` or a short output.
pub fn trim_i8_encode(out: &mut [u8], x: &[i8], bits: u32) -> Result<usize> {
    if bits == 0 || bits > 8 {
        return Err(Error::invalid_argument(DETAIL_ENCODING));
    }
    let maximum: i16 = i16::try_from((1_i32 << (bits - 1)) - 1).unwrap_or(0);
    let minimum = -maximum;
    for value in x {
        let wide = i16::from(*value);
        if wide < minimum || wide > maximum {
            return Err(Error::out_of_range(DETAIL_ENCODING));
        }
    }
    let n = x.len();
    let out_len = n
        .checked_mul(usize::try_from(bits).unwrap_or(0))
        .map(|value| value.wrapping_add(7) >> 3)
        .ok_or_else(|| Error::overflow(DETAIL_LENGTH))?;
    if out_len > out.len() {
        return Err(Error::invalid_length(DETAIL_LENGTH));
    }
    let mask = 1_u32
        .checked_shl(bits)
        .map(|value| value.wrapping_sub(1))
        .unwrap_or(0);
    let mut accumulator: u32 = 0;
    let mut accumulator_len: u32 = 0;
    let mut position = 0_usize;
    for value in x {
        let unsigned = u32::from(u8::from_ne_bytes(value.to_ne_bytes()));
        accumulator = accumulator.wrapping_shl(bits) | (unsigned & mask);
        accumulator_len = accumulator_len.wrapping_add(bits);
        while accumulator_len >= 8 {
            accumulator_len = accumulator_len.wrapping_sub(8);
            if let Some(slot) = out.get_mut(position) {
                *slot = byte_from_u32(accumulator >> accumulator_len);
            }
            position = position.wrapping_add(1);
        }
    }
    if accumulator_len > 0
        && let Some(slot) = out.get_mut(position)
    {
        *slot = byte_from_u32(accumulator.wrapping_shl(8 - accumulator_len));
    }
    Ok(out_len)
}

/// Decodes signed 8-bit values with a fixed bit width.
///
/// Returns the number of bytes consumed.
///
/// # Errors
///
/// Rejects a short input, the forbidden `-2^(bits-1)` value, or non-zero
/// trailing bits.
pub fn trim_i8_decode(x: &mut [i8], bits: u32, input: &[u8]) -> Result<usize> {
    if bits == 0 || bits > 8 {
        return Err(Error::invalid_argument(DETAIL_ENCODING));
    }
    let n = x.len();
    let in_len = n
        .checked_mul(usize::try_from(bits).unwrap_or(0))
        .map(|value| value.wrapping_add(7) >> 3)
        .ok_or_else(|| Error::overflow(DETAIL_LENGTH))?;
    if in_len > input.len() {
        return Err(Error::invalid_length(DETAIL_LENGTH));
    }
    let mask1 = 1_u32
        .checked_shl(bits)
        .map(|value| value.wrapping_sub(1))
        .unwrap_or(0);
    let mask2 = 1_u32.checked_shl(bits.wrapping_sub(1)).unwrap_or(0);
    let mut accumulator: u32 = 0;
    let mut accumulator_len: u32 = 0;
    let mut read = 0_usize;
    let mut written = 0_usize;
    while written < n {
        let byte = input.get(read).copied().unwrap_or(0);
        read = read.wrapping_add(1);
        accumulator = accumulator.wrapping_shl(8) | u32::from(byte);
        accumulator_len = accumulator_len.wrapping_add(8);
        while accumulator_len >= bits && written < n {
            accumulator_len = accumulator_len.wrapping_sub(bits);
            let mut word = (accumulator >> accumulator_len) & mask1;
            word |= 0_u32.wrapping_sub(word & mask2);
            if word == 0_u32.wrapping_sub(mask2) {
                return Err(Error::out_of_range(DETAIL_ENCODING));
            }
            word |= 0_u32.wrapping_sub(word & mask2);
            let byte = u8::try_from(word & 0xFF).unwrap_or(0);
            if let Some(slot) = x.get_mut(written) {
                *slot = i8::from_ne_bytes([byte]);
            }
            written = written.wrapping_add(1);
        }
    }
    let mask = 1_u32
        .checked_shl(accumulator_len)
        .map(|value| value.wrapping_sub(1))
        .unwrap_or(0);
    if accumulator & mask != 0 {
        return Err(Error::invalid_argument(DETAIL_ENCODING));
    }
    Ok(in_len)
}

/// Encodes signature coefficients with the variable-length `comp` format.
///
/// Returns the number of bytes written.
///
/// # Errors
///
/// Rejects a coefficient outside `-2047..=2047` or a short output.
pub fn comp_encode(out: &mut [u8], x: &[i16]) -> Result<usize> {
    for value in x {
        if *value < -2047 || *value > 2047 {
            return Err(Error::out_of_range(DETAIL_ENCODING));
        }
    }
    let mut accumulator: u32 = 0;
    let mut accumulator_len: u32 = 0;
    let mut written = 0_usize;
    for value in x {
        accumulator = accumulator.wrapping_shl(1);
        let mut magnitude = i32::from(*value);
        if magnitude < 0 {
            magnitude = magnitude.wrapping_neg();
            accumulator |= 1;
        }
        let mut word = u32::try_from(magnitude).unwrap_or(0);
        accumulator = accumulator.wrapping_shl(7) | (word & 127);
        word >>= 7;
        accumulator_len = accumulator_len.wrapping_add(8);
        accumulator = accumulator.wrapping_shl(word.wrapping_add(1)) | 1;
        accumulator_len = accumulator_len.wrapping_add(word.wrapping_add(1));
        while accumulator_len >= 8 {
            accumulator_len = accumulator_len.wrapping_sub(8);
            if let Some(slot) = out.get_mut(written) {
                *slot = byte_from_u32(accumulator >> accumulator_len);
            } else {
                return Err(Error::invalid_length(DETAIL_LENGTH));
            }
            written = written.wrapping_add(1);
        }
    }
    if accumulator_len > 0 {
        if let Some(slot) = out.get_mut(written) {
            *slot = byte_from_u32(accumulator.wrapping_shl(8 - accumulator_len));
        } else {
            return Err(Error::invalid_length(DETAIL_LENGTH));
        }
        written = written.wrapping_add(1);
    }
    Ok(written)
}

/// Decodes signature coefficients from the `comp` format.
///
/// Returns the number of bytes consumed.
///
/// # Errors
///
/// Rejects a short input, an over-long coefficient, `-0`, or non-zero trailing
/// bits.
pub fn comp_decode(x: &mut [i16], input: &[u8]) -> Result<usize> {
    let n = x.len();
    let mut accumulator: u32 = 0;
    let mut accumulator_len: u32 = 0;
    let mut read = 0_usize;
    for index in 0..n {
        let byte = input
            .get(read)
            .copied()
            .ok_or_else(|| Error::invalid_length(DETAIL_LENGTH))?;
        read = read.wrapping_add(1);
        accumulator = accumulator.wrapping_shl(8) | u32::from(byte);
        let window = accumulator >> accumulator_len;
        let sign = window & 128;
        let mut magnitude = window & 127;
        loop {
            if accumulator_len == 0 {
                let byte = input
                    .get(read)
                    .copied()
                    .ok_or_else(|| Error::invalid_length(DETAIL_LENGTH))?;
                read = read.wrapping_add(1);
                accumulator = accumulator.wrapping_shl(8) | u32::from(byte);
                accumulator_len = 8;
            }
            accumulator_len = accumulator_len.wrapping_sub(1);
            if (accumulator >> accumulator_len) & 1 != 0 {
                break;
            }
            magnitude = magnitude.wrapping_add(128);
            if magnitude > 2047 {
                return Err(Error::out_of_range(DETAIL_ENCODING));
            }
        }
        if sign != 0 && magnitude == 0 {
            return Err(Error::invalid_argument(DETAIL_ENCODING));
        }
        let wide = i16::try_from(magnitude).unwrap_or(i16::MAX);
        let value = if sign != 0 {
            0_i16.wrapping_sub(wide)
        } else {
            wide
        };
        if let Some(slot) = x.get_mut(index) {
            *slot = value;
        }
    }
    let mask = 1_u32
        .checked_shl(accumulator_len)
        .map(|value| value.wrapping_sub(1))
        .unwrap_or(0);
    if accumulator & mask != 0 {
        return Err(Error::invalid_argument(DETAIL_ENCODING));
    }
    Ok(read)
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::arithmetic_side_effects,
        clippy::as_conversions,
        clippy::indexing_slicing,
        clippy::unreachable
    )]

    use super::*;

    #[test]
    fn modq_roundtrip() {
        let mut values = [0_u16; 8];
        for (index, slot) in values.iter_mut().enumerate() {
            *slot = u16::try_from(index * 1536 + 1).unwrap_or(0);
        }
        let mut encoded = [0_u8; 14];
        let written = modq_encode(&mut encoded, &values).unwrap_or(0);
        assert_eq!(written, 14);
        let mut decoded = [0_u16; 8];
        let read = modq_decode(&mut decoded, &encoded).unwrap_or(0);
        assert_eq!(read, 14);
        assert_eq!(decoded, values);
    }

    #[test]
    fn modq_rejects_non_canonical() {
        let mut encoded = [0_u8; 14];
        assert!(modq_encode(&mut encoded, &[12_289_u16; 8]).is_err());
        // Trailing bits set.
        let mut bad = [0xFF_u8; 14];
        assert!(modq_decode(&mut [0_u16; 8], &bad).is_err());
        if let Some(first) = bad.first_mut() {
            *first = 0;
        }
        assert!(modq_decode(&mut [0_u16; 8], &bad).is_err());
    }

    #[test]
    fn trim_roundtrip() {
        let values = [-1_i8, 0, 1, 2, -3, 7, -8, 5, 4, -2, 6, -7, 3, 0, -5, 1];
        let mut encoded = [0_u8; 12];
        let written = trim_i8_encode(&mut encoded, &values, 5).unwrap_or(0);
        assert_eq!(written, 10);
        let mut decoded = [0_i8; 16];
        let read = trim_i8_decode(&mut decoded, 5, &encoded).unwrap_or(0);
        assert_eq!(read, 10);
        assert_eq!(decoded, values);
    }

    #[test]
    fn trim_rejects_forbidden_value() {
        // -2^(bits-1) is forbidden: encode rejects it.
        let mut encoded = [0_u8; 4];
        assert!(trim_i8_encode(&mut encoded, &[-8_i8, 0, 0, 0], 4).is_err());
        // 0b1000 repeated encodes the forbidden -8.
        let bad = [0x88_u8, 0x88, 0x88, 0x88];
        assert!(trim_i8_decode(&mut [0_i8; 4], 4, &bad).is_err());
    }

    #[test]
    fn comp_roundtrip() {
        let values = [
            0_i16, 1, -1, 127, -127, 128, -128, 2047, -2047, 5, -5, 300, -300,
        ];
        let mut encoded = [0_u8; 64];
        let written = comp_encode(&mut encoded, &values).unwrap_or(0);
        assert!(written > 0);
        let mut decoded = [0_i16; 13];
        let read = comp_decode(&mut decoded, encoded.get(..written).unwrap_or(&[])).unwrap_or(0);
        assert_eq!(read, written);
        assert_eq!(decoded, values);
    }

    #[test]
    fn comp_rejects_negative_zero_and_overflow() {
        // Sign bit set, magnitude zero: -0.
        assert!(comp_decode(&mut [0_i16; 1], &[0x80, 0x80]).is_err());
        // Magnitude grows past 2047.
        let long = [0xFF_u8; 8];
        assert!(comp_decode(&mut [0_i16; 1], &long).is_err());
        assert!(comp_encode(&mut [0_u8; 8], &[2048_i16]).is_err());
    }
}
