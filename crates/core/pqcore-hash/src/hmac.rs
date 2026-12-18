//! HMAC-SHA-256 and HMAC-SHA-512 (RFC 2104, FIPS 198-1).

use pqcore_types::error::{Error, Result};

use crate::sha2::{Sha256, Sha512};

const SHA256_BLOCK: usize = 64;
const SHA512_BLOCK: usize = 128;
const INNER_PAD: u8 = 0x36;
const OUTER_PAD: u8 = 0x5C;
const DETAIL_KEY: u32 = 0x0401;
const DETAIL_TAG: u32 = 0x0402;

fn key_block<const BLOCK: usize>(key: &[u8], digest: Option<[u8; 64]>) -> Result<[u8; BLOCK]> {
    let mut block = [0_u8; BLOCK];
    if key.len() > BLOCK {
        let digest = digest.ok_or(Error::internal(DETAIL_KEY))?;
        let target = block
            .get_mut(..digest.len())
            .ok_or(Error::internal(DETAIL_KEY))?;
        target.copy_from_slice(&digest);
    } else {
        let target = block
            .get_mut(..key.len())
            .ok_or(Error::internal(DETAIL_KEY))?;
        target.copy_from_slice(key);
    }
    Ok(block)
}

/// Computes HMAC-SHA-256.
///
/// # Errors
///
/// Propagates hash state errors.
pub fn hmac_sha256(key: &[u8], message: &[u8]) -> Result<[u8; 32]> {
    let long_key = if key.len() > SHA256_BLOCK {
        let mut hasher = Sha256::new();
        hasher.update(key)?;
        let digest = hasher.digest()?;
        let mut expanded = [0_u8; 64];
        let target = expanded
            .get_mut(..digest.len())
            .ok_or(Error::internal(DETAIL_KEY))?;
        target.copy_from_slice(&digest);
        Some(expanded)
    } else {
        None
    };
    let key_block = key_block::<SHA256_BLOCK>(key, long_key)?;

    let mut inner_pad = [0_u8; SHA256_BLOCK];
    let mut outer_pad = [0_u8; SHA256_BLOCK];
    for (inner, key_byte) in inner_pad.iter_mut().zip(key_block.iter()) {
        *inner = *key_byte ^ INNER_PAD;
    }
    for (outer, key_byte) in outer_pad.iter_mut().zip(key_block.iter()) {
        *outer = *key_byte ^ OUTER_PAD;
    }

    let mut inner = Sha256::new();
    inner.update(&inner_pad)?;
    inner.update(message)?;
    let inner_digest = inner.digest()?;

    let mut outer = Sha256::new();
    outer.update(&outer_pad)?;
    outer.update(&inner_digest)?;
    outer.digest()
}

/// Computes HMAC-SHA-512.
///
/// # Errors
///
/// Propagates hash state errors.
pub fn hmac_sha512(key: &[u8], message: &[u8]) -> Result<[u8; 64]> {
    let long_key = if key.len() > SHA512_BLOCK {
        let mut hasher = Sha512::new();
        hasher.update(key)?;
        let digest = hasher.digest()?;
        let mut expanded = [0_u8; 64];
        let target = expanded
            .get_mut(..digest.len())
            .ok_or(Error::internal(DETAIL_KEY))?;
        target.copy_from_slice(&digest);
        Some(expanded)
    } else {
        None
    };
    let key_block = key_block::<SHA512_BLOCK>(key, long_key)?;

    let mut inner_pad = [0_u8; SHA512_BLOCK];
    let mut outer_pad = [0_u8; SHA512_BLOCK];
    for (inner, key_byte) in inner_pad.iter_mut().zip(key_block.iter()) {
        *inner = *key_byte ^ INNER_PAD;
    }
    for (outer, key_byte) in outer_pad.iter_mut().zip(key_block.iter()) {
        *outer = *key_byte ^ OUTER_PAD;
    }

    let mut inner = Sha512::new();
    inner.update(&inner_pad)?;
    inner.update(message)?;
    let inner_digest = inner.digest()?;

    let mut outer = Sha512::new();
    outer.update(&outer_pad)?;
    outer.update(&inner_digest)?;
    outer.digest()
}

/// Verifies an HMAC-SHA-256 tag in constant time.
///
/// # Errors
///
/// Returns [`ErrorCode::AuthenticationFailed`] when the tag does not match.
///
/// [`ErrorCode::AuthenticationFailed`]: pqcore_types::error::ErrorCode::AuthenticationFailed
pub fn verify_hmac_sha256(key: &[u8], message: &[u8], tag: &[u8]) -> Result<()> {
    let expected = hmac_sha256(key, message)?;
    if pqcore_ct::eq_bytes(&expected, tag) {
        Ok(())
    } else {
        Err(Error::authentication_failed(DETAIL_TAG))
    }
}

/// Verifies an HMAC-SHA-512 tag in constant time.
///
/// # Errors
///
/// Returns [`ErrorCode::AuthenticationFailed`] when the tag does not match.
///
/// [`ErrorCode::AuthenticationFailed`]: pqcore_types::error::ErrorCode::AuthenticationFailed
pub fn verify_hmac_sha512(key: &[u8], message: &[u8], tag: &[u8]) -> Result<()> {
    let expected = hmac_sha512(key, message)?;
    if pqcore_ct::eq_bytes(&expected, tag) {
        Ok(())
    } else {
        Err(Error::authentication_failed(DETAIL_TAG))
    }
}
