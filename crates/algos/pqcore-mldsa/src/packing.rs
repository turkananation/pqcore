//! ML-DSA key and signature packing (FIPS 204 Algorithms 22 to 26).

use pqcore_secret::zeroize_volatile_i32;
use pqcore_types::error::{Error, Result};

use crate::ntt::{N, Poly};
use crate::params::MlDsaParams;

const DETAIL_LENGTH: u32 = 0x0121;
const DETAIL_BITS: u32 = 0x0122;
const DETAIL_RANGE: u32 = 0x0123;
const DETAIL_HINT: u32 = 0x0124;
const T1_BITS: usize = 10;
const T0_BYTES: usize = 416;
const HALF_12: i32 = 4096;

fn low_i32(value: u64) -> i32 {
    let [b0, b1, b2, b3, _, _, _, _] = value.to_le_bytes();
    i32::from_le_bytes([b0, b1, b2, b3])
}

fn bit_mask(bits: usize) -> Result<u64> {
    if bits == 0 || bits > 32 {
        return Err(Error::invalid_argument(DETAIL_BITS));
    }
    let shift =
        u32::try_from(64_usize.wrapping_sub(bits)).map_err(|_| Error::internal(DETAIL_BITS))?;
    Ok(u64::MAX.wrapping_shr(shift))
}

fn packed_length(count: usize, bits: usize) -> Result<usize> {
    let total = count
        .checked_mul(bits)
        .ok_or(Error::overflow(DETAIL_LENGTH))?;
    Ok(total.wrapping_add(7).wrapping_div(8))
}

/// Packs non-negative `bits`-wide values, least significant bit first.
pub fn pack_bits(values: &[i32], bits: usize, out: &mut [u8]) -> Result<()> {
    let mask = bit_mask(bits)?;
    if out.len() != packed_length(values.len(), bits)? {
        return Err(Error::invalid_length(DETAIL_LENGTH));
    }
    let mut accumulator = 0_u64;
    let mut available = 0_usize;
    let mut written = 0_usize;
    for value in values {
        let wide = u32::from_ne_bytes(value.to_ne_bytes());
        accumulator |= (u64::from(wide) & mask)
            .wrapping_shl(u32::try_from(available).map_err(|_| Error::internal(DETAIL_BITS))?);
        available = available.wrapping_add(bits);
        while available >= 8 {
            let [byte, _, _, _, _, _, _, _] = accumulator.to_le_bytes();
            let slot = out.get_mut(written).ok_or(Error::internal(DETAIL_LENGTH))?;
            *slot = byte;
            written = written.wrapping_add(1);
            accumulator = accumulator.wrapping_shr(8);
            available = available.wrapping_sub(8);
        }
    }
    if available > 0 {
        let [byte, _, _, _, _, _, _, _] = accumulator.to_le_bytes();
        let slot = out.get_mut(written).ok_or(Error::internal(DETAIL_LENGTH))?;
        *slot = byte;
        written = written.wrapping_add(1);
    }
    if written != out.len() {
        return Err(Error::internal(DETAIL_LENGTH));
    }
    Ok(())
}

/// Unpacks non-negative `bits`-wide values, least significant bit first.
pub fn unpack_bits(input: &[u8], bits: usize, values: &mut [i32]) -> Result<()> {
    let mask = bit_mask(bits)?;
    if input.len() != packed_length(values.len(), bits)? {
        return Err(Error::invalid_length(DETAIL_LENGTH));
    }
    let mut accumulator = 0_u64;
    let mut available = 0_usize;
    let mut read = 0_usize;
    for slot in values.iter_mut() {
        while available < bits {
            let byte = input
                .get(read)
                .copied()
                .ok_or(Error::internal(DETAIL_LENGTH))?;
            read = read.wrapping_add(1);
            accumulator |= u64::from(byte)
                .wrapping_shl(u32::try_from(available).map_err(|_| Error::internal(DETAIL_BITS))?);
            available = available.wrapping_add(8);
        }
        *slot = low_i32(accumulator & mask);
        accumulator = accumulator
            .wrapping_shr(u32::try_from(bits).map_err(|_| Error::internal(DETAIL_BITS))?);
        available = available.wrapping_sub(bits);
    }
    Ok(())
}

fn slice_mut(bytes: &mut [u8], start: usize, length: usize) -> Result<&mut [u8]> {
    let end = start
        .checked_add(length)
        .ok_or(Error::overflow(DETAIL_LENGTH))?;
    bytes
        .get_mut(start..end)
        .ok_or(Error::invalid_length(DETAIL_LENGTH))
}

fn slice(bytes: &[u8], start: usize, length: usize) -> Result<&[u8]> {
    let end = start
        .checked_add(length)
        .ok_or(Error::overflow(DETAIL_LENGTH))?;
    bytes
        .get(start..end)
        .ok_or(Error::invalid_length(DETAIL_LENGTH))
}

fn copy_fixed(destination: &mut [u8], source: &[u8]) -> Result<()> {
    if destination.len() != source.len() {
        return Err(Error::invalid_length(DETAIL_LENGTH));
    }
    destination.copy_from_slice(source);
    Ok(())
}

/// Encodes a public key: `rho || t1`.
pub fn pk_encode<P: MlDsaParams>(rho: &[u8; 32], t1: &[Poly], out: &mut [u8]) -> Result<()> {
    if out.len() != P::PUBLIC_KEY_BYTES {
        return Err(Error::invalid_length(DETAIL_LENGTH));
    }
    copy_fixed(slice_mut(out, 0, 32)?, rho)?;
    let mut offset = 32_usize;
    for poly in t1.iter().take(P::K) {
        let chunk = slice_mut(out, offset, 320)?;
        pack_bits(poly, T1_BITS, chunk)?;
        offset = offset.wrapping_add(320);
    }
    Ok(())
}

/// Decodes a public key: `rho || t1`.
pub fn pk_decode<P: MlDsaParams>(input: &[u8], rho: &mut [u8; 32], t1: &mut [Poly]) -> Result<()> {
    if input.len() != P::PUBLIC_KEY_BYTES {
        return Err(Error::invalid_length(DETAIL_LENGTH));
    }
    rho.copy_from_slice(slice(input, 0, 32)?);
    for (index, poly) in t1.iter_mut().take(P::K).enumerate() {
        let start = 32_usize
            .checked_add(
                index
                    .checked_mul(320)
                    .ok_or(Error::overflow(DETAIL_LENGTH))?,
            )
            .ok_or(Error::overflow(DETAIL_LENGTH))?;
        unpack_bits(slice(input, start, 320)?, T1_BITS, poly)?;
    }
    Ok(())
}

/// Encodes a secret key.
pub fn sk_encode<P: MlDsaParams>(
    rho: &[u8; 32],
    key: &[u8; 32],
    tr: &[u8; 64],
    s1: &[Poly],
    s2: &[Poly],
    t0: &[Poly],
    out: &mut [u8],
) -> Result<()> {
    if out.len() != P::SECRET_KEY_BYTES {
        return Err(Error::invalid_length(DETAIL_LENGTH));
    }
    copy_fixed(slice_mut(out, 0, 32)?, rho)?;
    copy_fixed(slice_mut(out, 32, 32)?, key)?;
    copy_fixed(slice_mut(out, 64, 64)?, tr)?;
    let eta_poly_bytes = 32_usize
        .checked_mul(P::ETA_BITS)
        .ok_or(Error::overflow(DETAIL_LENGTH))?;
    let mut offset = 128_usize;
    for poly in s1.iter().take(P::L) {
        encode_eta(
            poly,
            P::ETA,
            P::ETA_BITS,
            slice_mut(out, offset, eta_poly_bytes)?,
        )?;
        offset = offset.wrapping_add(eta_poly_bytes);
    }
    for poly in s2.iter().take(P::K) {
        encode_eta(
            poly,
            P::ETA,
            P::ETA_BITS,
            slice_mut(out, offset, eta_poly_bytes)?,
        )?;
        offset = offset.wrapping_add(eta_poly_bytes);
    }
    for poly in t0.iter().take(P::K) {
        encode_t0(poly, slice_mut(out, offset, T0_BYTES)?)?;
        offset = offset.wrapping_add(T0_BYTES);
    }
    Ok(())
}

fn encode_eta(poly: &Poly, eta: u32, bits: usize, out: &mut [u8]) -> Result<()> {
    let bound = i32::try_from(eta).map_err(|_| Error::internal(DETAIL_RANGE))?;
    let mut mapped = [0_i32; N];
    for (slot, coefficient) in mapped.iter_mut().zip(poly.iter()) {
        *slot = bound.wrapping_sub(*coefficient);
    }
    let result = pack_bits(&mapped, bits, out);
    zeroize_volatile_i32(&mut mapped);
    result
}

fn decode_eta(input: &[u8], eta: u32, bits: usize, poly: &mut Poly) -> Result<()> {
    unpack_bits(input, bits, poly)?;
    let bound = i32::try_from(eta).map_err(|_| Error::internal(DETAIL_RANGE))?;
    // Scan every coefficient and accumulate the range violation in a sign
    // bit. Returning early would make the runtime depend on which secret
    // coefficient is malformed; only the aggregate validity is revealed.
    let mut invalid = 0_i32;
    for coefficient in poly.iter_mut() {
        *coefficient = bound.wrapping_sub(*coefficient);
        let sign = coefficient.wrapping_shr(31);
        let magnitude = coefficient.wrapping_add(sign) ^ sign;
        invalid |= bound.wrapping_sub(magnitude).wrapping_shr(31);
    }
    if invalid != 0 {
        return Err(Error::out_of_range(DETAIL_RANGE));
    }
    Ok(())
}

fn encode_t0(poly: &Poly, out: &mut [u8]) -> Result<()> {
    let mut mapped = [0_i32; N];
    for (slot, coefficient) in mapped.iter_mut().zip(poly.iter()) {
        *slot = HALF_12.wrapping_sub(*coefficient);
    }
    let result = pack_bits(&mapped, 13, out);
    zeroize_volatile_i32(&mut mapped);
    result
}

fn decode_t0(input: &[u8], poly: &mut Poly) -> Result<()> {
    unpack_bits(input, 13, poly)?;
    for coefficient in poly.iter_mut() {
        *coefficient = HALF_12.wrapping_sub(*coefficient);
    }
    Ok(())
}

/// Decodes a secret key.
pub fn sk_decode<P: MlDsaParams>(
    input: &[u8],
    rho: &mut [u8; 32],
    key: &mut [u8; 32],
    tr: &mut [u8; 64],
    s1: &mut [Poly],
    s2: &mut [Poly],
    t0: &mut [Poly],
) -> Result<()> {
    if input.len() != P::SECRET_KEY_BYTES {
        return Err(Error::invalid_length(DETAIL_LENGTH));
    }
    rho.copy_from_slice(slice(input, 0, 32)?);
    key.copy_from_slice(slice(input, 32, 32)?);
    tr.copy_from_slice(slice(input, 64, 64)?);
    let eta_poly_bytes = 32_usize
        .checked_mul(P::ETA_BITS)
        .ok_or(Error::overflow(DETAIL_LENGTH))?;
    let mut offset = 128_usize;
    for poly in s1.iter_mut().take(P::L) {
        decode_eta(
            slice(input, offset, eta_poly_bytes)?,
            P::ETA,
            P::ETA_BITS,
            poly,
        )?;
        offset = offset.wrapping_add(eta_poly_bytes);
    }
    for poly in s2.iter_mut().take(P::K) {
        decode_eta(
            slice(input, offset, eta_poly_bytes)?,
            P::ETA,
            P::ETA_BITS,
            poly,
        )?;
        offset = offset.wrapping_add(eta_poly_bytes);
    }
    for poly in t0.iter_mut().take(P::K) {
        decode_t0(slice(input, offset, T0_BYTES)?, poly)?;
        offset = offset.wrapping_add(T0_BYTES);
    }
    Ok(())
}

/// Encodes the `w1` vector for the challenge hash.
pub fn w1_encode<P: MlDsaParams>(w1: &[Poly], out: &mut [u8]) -> Result<()> {
    let poly_bytes = 32_usize
        .checked_mul(P::W1_BITS)
        .ok_or(Error::overflow(DETAIL_LENGTH))?;
    let expected = poly_bytes
        .checked_mul(P::K)
        .ok_or(Error::overflow(DETAIL_LENGTH))?;
    if out.len() != expected {
        return Err(Error::invalid_length(DETAIL_LENGTH));
    }
    for (index, poly) in w1.iter().take(P::K).enumerate() {
        let start = index
            .checked_mul(poly_bytes)
            .ok_or(Error::overflow(DETAIL_LENGTH))?;
        pack_bits(poly, P::W1_BITS, slice_mut(out, start, poly_bytes)?)?;
    }
    Ok(())
}

/// Encodes a signature: `c~ || z || hint`.
pub fn sig_encode<P: MlDsaParams>(
    c_tilde: &[u8],
    z: &[Poly],
    hint: &[Poly],
    out: &mut [u8],
) -> Result<()> {
    if c_tilde.len() != P::C_TILDE_BYTES || out.len() != signature_bytes::<P>()? {
        return Err(Error::invalid_length(DETAIL_LENGTH));
    }
    copy_fixed(slice_mut(out, 0, P::C_TILDE_BYTES)?, c_tilde)?;
    let z_poly_bytes = 32_usize
        .checked_mul(P::Z_BITS)
        .ok_or(Error::overflow(DETAIL_LENGTH))?;
    let mut offset = P::C_TILDE_BYTES;
    for poly in z.iter().take(P::L) {
        let mut mapped = [0_i32; N];
        for (slot, coefficient) in mapped.iter_mut().zip(poly.iter()) {
            *slot = P::GAMMA1.wrapping_sub(*coefficient);
        }
        let chunk = slice_mut(out, offset, z_poly_bytes)?;
        let result = pack_bits(&mapped, P::Z_BITS, chunk);
        zeroize_volatile_i32(&mut mapped);
        result?;
        offset = offset.wrapping_add(z_poly_bytes);
    }
    encode_hint(
        hint,
        P::OMEGA,
        P::K,
        slice_mut(out, offset, P::OMEGA.wrapping_add(P::K))?,
    )
}

fn encode_hint(hint: &[Poly], omega: usize, k: usize, out: &mut [u8]) -> Result<()> {
    if out.len() != omega.wrapping_add(k) {
        return Err(Error::invalid_length(DETAIL_LENGTH));
    }
    let mut position = 0_usize;
    for (row, poly) in hint.iter().take(k).enumerate() {
        for (index, coefficient) in poly.iter().enumerate() {
            if *coefficient != 0 {
                if position >= omega {
                    return Err(Error::out_of_range(DETAIL_HINT));
                }
                let slot = out.get_mut(position).ok_or(Error::internal(DETAIL_HINT))?;
                *slot = u8::try_from(index).map_err(|_| Error::internal(DETAIL_HINT))?;
                position = position.wrapping_add(1);
            }
        }
        // FIPS 204 sigEncode stores the cumulative hint count per row.
        let count_slot = out
            .get_mut(omega.wrapping_add(row))
            .ok_or(Error::internal(DETAIL_HINT))?;
        *count_slot = u8::try_from(position).map_err(|_| Error::internal(DETAIL_HINT))?;
    }
    for slot in out
        .iter_mut()
        .skip(position)
        .take(omega.wrapping_sub(position))
    {
        *slot = 0;
    }
    Ok(())
}

/// Returns the encoded signature length for `P`.
pub fn signature_bytes<P: MlDsaParams>() -> Result<usize> {
    let z_bytes = 32_usize
        .checked_mul(P::Z_BITS)
        .and_then(|value| value.checked_mul(P::L))
        .ok_or(Error::overflow(DETAIL_LENGTH))?;
    P::C_TILDE_BYTES
        .checked_add(z_bytes)
        .and_then(|value| value.checked_add(P::OMEGA))
        .and_then(|value| value.checked_add(P::K))
        .ok_or(Error::overflow(DETAIL_LENGTH))
}

/// Decodes a signature.
pub fn sig_decode<P: MlDsaParams>(
    input: &[u8],
    c_tilde: &mut [u8],
    z: &mut [Poly],
    hint: &mut [Poly],
) -> Result<()> {
    if c_tilde.len() != P::C_TILDE_BYTES || input.len() != signature_bytes::<P>()? {
        return Err(Error::invalid_length(DETAIL_LENGTH));
    }
    c_tilde.copy_from_slice(slice(input, 0, P::C_TILDE_BYTES)?);
    let z_poly_bytes = 32_usize
        .checked_mul(P::Z_BITS)
        .ok_or(Error::overflow(DETAIL_LENGTH))?;
    let mut offset = P::C_TILDE_BYTES;
    for poly in z.iter_mut().take(P::L) {
        unpack_bits(slice(input, offset, z_poly_bytes)?, P::Z_BITS, poly)?;
        for coefficient in poly.iter_mut() {
            *coefficient = P::GAMMA1.wrapping_sub(*coefficient);
            if coefficient.wrapping_abs() >= P::GAMMA1 {
                return Err(Error::out_of_range(DETAIL_RANGE));
            }
        }
        offset = offset.wrapping_add(z_poly_bytes);
    }
    decode_hint(
        slice(input, offset, P::OMEGA.wrapping_add(P::K))?,
        P::OMEGA,
        P::K,
        hint,
    )
}

fn decode_hint(input: &[u8], omega: usize, k: usize, hint: &mut [Poly]) -> Result<()> {
    if input.len() != omega.wrapping_add(k) {
        return Err(Error::invalid_length(DETAIL_LENGTH));
    }
    let mut index = 0_usize;
    for (row, poly) in hint.iter_mut().take(k).enumerate() {
        let limit = usize::from(input.get(omega.wrapping_add(row)).copied().unwrap_or(0));
        if limit < index || limit > omega {
            return Err(Error::out_of_range(DETAIL_HINT));
        }
        for position in index..limit {
            let coefficient = usize::from(input.get(position).copied().unwrap_or(0));
            if position > index {
                let previous =
                    usize::from(input.get(position.wrapping_sub(1)).copied().unwrap_or(0));
                if coefficient <= previous {
                    return Err(Error::out_of_range(DETAIL_HINT));
                }
            }
            if let Some(slot) = poly.get_mut(coefficient) {
                *slot = 1;
            } else {
                return Err(Error::out_of_range(DETAIL_HINT));
            }
        }
        index = limit;
    }
    for position in index..omega {
        if input.get(position).copied().unwrap_or(0) != 0 {
            return Err(Error::out_of_range(DETAIL_HINT));
        }
    }
    Ok(())
}
