//! HMAC-SHA-256 and HMAC-SHA-512 (RFC 2104, FIPS 198-1).
//!
//! Key blocks, inner/outer pads, and intermediate digests are held in
//! [`SecretBytes`] so they are volatile-zeroized on every exit path.

use pqcore_secret::SecretBytes;
use pqcore_types::error::{Error, Result};

use crate::sha2::{Sha256, Sha512};

const SHA256_BLOCK: usize = 64;
const SHA512_BLOCK: usize = 128;
const INNER_PAD: u8 = 0x36;
const OUTER_PAD: u8 = 0x5C;
const DETAIL_KEY: u32 = 0x0401;
const DETAIL_TAG: u32 = 0x0402;

fn key_block<const BLOCK: usize>(
    key: &[u8],
    long_digest: Option<&[u8]>,
) -> Result<SecretBytes<BLOCK>> {
    let mut block = SecretBytes::<BLOCK>::zeroed();
    let source = match long_digest {
        Some(digest) => digest,
        None => key,
    };
    let target = block
        .as_mut_secret_slice()
        .get_mut(..source.len())
        .ok_or(Error::internal(DETAIL_KEY))?;
    target.copy_from_slice(source);
    Ok(block)
}

fn pads<const BLOCK: usize>(
    key: &[u8],
    long_digest: Option<&[u8]>,
) -> Result<(SecretBytes<BLOCK>, SecretBytes<BLOCK>)> {
    let key_block = key_block::<BLOCK>(key, long_digest)?;
    let mut inner = SecretBytes::<BLOCK>::zeroed();
    let mut outer = SecretBytes::<BLOCK>::zeroed();
    for ((inner_slot, outer_slot), key_byte) in inner
        .as_mut_secret_slice()
        .iter_mut()
        .zip(outer.as_mut_secret_slice().iter_mut())
        .zip(key_block.as_secret_slice().iter())
    {
        *inner_slot = *key_byte ^ INNER_PAD;
        *outer_slot = *key_byte ^ OUTER_PAD;
    }
    Ok((inner, outer))
}

/// Computes HMAC-SHA-256 over a message provided as consecutive parts.
///
/// This is the streaming companion to [`hmac_sha256`] for callers that keep
/// domain-separation prefixes and message bytes in separate buffers.
///
/// # Errors
///
/// Propagates hash state errors.
pub fn hmac_sha256_parts(key: &[u8], parts: &[&[u8]]) -> Result<[u8; 32]> {
    let long = if key.len() > SHA256_BLOCK {
        let mut hasher = Sha256::new();
        hasher.update(key)?;
        Some(SecretBytes::<32>::from_array(hasher.digest()?))
    } else {
        None
    };
    let long_slice = long.as_ref().map(SecretBytes::as_secret_slice);
    let (inner_pad, outer_pad) = pads::<SHA256_BLOCK>(key, long_slice)?;
    let mut inner = Sha256::new();
    inner.update(inner_pad.as_secret_slice())?;
    for part in parts {
        inner.update(part)?;
    }
    let inner_digest = SecretBytes::<32>::from_array(inner.digest()?);
    let mut outer = Sha256::new();
    outer.update(outer_pad.as_secret_slice())?;
    outer.update(inner_digest.as_secret_slice())?;
    outer.digest()
}

/// Computes HMAC-SHA-256.
///
/// # Errors
///
/// Propagates hash state errors.
pub fn hmac_sha256(key: &[u8], message: &[u8]) -> Result<[u8; 32]> {
    hmac_sha256_parts(key, &[message])
}

/// Computes HMAC-SHA-512 over a message provided as consecutive parts.
///
/// This is the streaming companion to [`hmac_sha512`] for callers that keep
/// domain-separation prefixes and message bytes in separate buffers.
///
/// # Errors
///
/// Propagates hash state errors.
pub fn hmac_sha512_parts(key: &[u8], parts: &[&[u8]]) -> Result<[u8; 64]> {
    let long = if key.len() > SHA512_BLOCK {
        let mut hasher = Sha512::new();
        hasher.update(key)?;
        Some(SecretBytes::<64>::from_array(hasher.digest()?))
    } else {
        None
    };
    let long_slice = long.as_ref().map(SecretBytes::as_secret_slice);
    let (inner_pad, outer_pad) = pads::<SHA512_BLOCK>(key, long_slice)?;
    let mut inner = Sha512::new();
    inner.update(inner_pad.as_secret_slice())?;
    for part in parts {
        inner.update(part)?;
    }
    let inner_digest = SecretBytes::<64>::from_array(inner.digest()?);
    let mut outer = Sha512::new();
    outer.update(outer_pad.as_secret_slice())?;
    outer.update(inner_digest.as_secret_slice())?;
    outer.digest()
}

/// Computes HMAC-SHA-512.
///
/// # Errors
///
/// Propagates hash state errors.
pub fn hmac_sha512(key: &[u8], message: &[u8]) -> Result<[u8; 64]> {
    hmac_sha512_parts(key, &[message])
}

/// Verifies an HMAC-SHA-256 tag in constant time.
///
/// # Errors
///
/// Returns [`ErrorCode::AuthenticationFailed`] when the tag does not match.
///
/// [`ErrorCode::AuthenticationFailed`]: pqcore_types::error::ErrorCode::AuthenticationFailed
pub fn verify_hmac_sha256(key: &[u8], message: &[u8], tag: &[u8]) -> Result<()> {
    let expected = SecretBytes::<32>::from_array(hmac_sha256(key, message)?);
    if pqcore_ct::eq_bytes(expected.as_secret_slice(), tag) {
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
    let expected = SecretBytes::<64>::from_array(hmac_sha512(key, message)?);
    if pqcore_ct::eq_bytes(expected.as_secret_slice(), tag) {
        Ok(())
    } else {
        Err(Error::authentication_failed(DETAIL_TAG))
    }
}
