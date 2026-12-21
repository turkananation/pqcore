//! Strict, allocation-free LMS/HSS encodings.
//!
//! Parsers consume the entire input, check every length against the
//! parameter set, and reject unknown typecodes, mismatched nested typecodes,
//! `Nspk + 1 != L`, out-of-range leaf indices, and trailing bytes.

use pqcore_types::error::{Error, Result};

use crate::hss;
use crate::lms::{spec_from_typecodes, tree_params};
use crate::params::LmsSpec;
use crate::util::{slice, u32_be};

const DETAIL_LENGTH: u32 = 0x0250;
const DETAIL_TYPE: u32 = 0x0251;
const DETAIL_INDEX: u32 = 0x0252;

/// Parsed view of an LMS public key.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LmsPublicKeyRef<'a> {
    /// Full encoded bytes.
    pub bytes: &'a [u8],
    /// Resolved specification.
    pub spec: LmsSpec,
}

/// Parsed view of an LMS signature.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LmsSignatureRef<'a> {
    /// Full encoded bytes.
    pub bytes: &'a [u8],
    /// Resolved specification.
    pub spec: LmsSpec,
    /// Leaf index.
    pub index: u32,
}

/// Parsed view of an HSS public key.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HssPublicKeyRef<'a> {
    /// Full encoded bytes.
    pub bytes: &'a [u8],
    /// Number of levels.
    pub levels: usize,
    /// Level-0 LMS public key.
    pub top: LmsPublicKeyRef<'a>,
}

/// Parsed view of an HSS signature.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HssSignatureRef<'a> {
    /// Full encoded bytes.
    pub bytes: &'a [u8],
    /// `Nspk`, equal to `L - 1`.
    pub nspk: usize,
}

/// Parses an LMS public key and resolves its parameter set.
///
/// # Errors
///
/// Rejects wrong lengths, unknown typecodes, and hash-family mismatches.
pub fn lms_public_key(bytes: &[u8]) -> Result<LmsPublicKeyRef<'_>> {
    if bytes.len() < 8 {
        return Err(Error::invalid_length(DETAIL_LENGTH));
    }
    let spec = spec_from_typecodes(u32_be(bytes, 0), u32_be(bytes, 4))?;
    if bytes.len() != tree_params(spec).public_key_bytes() {
        return Err(Error::invalid_length(DETAIL_LENGTH));
    }
    Ok(LmsPublicKeyRef { bytes, spec })
}

/// Parses an LMS signature against its public-key specification.
///
/// # Errors
///
/// Rejects wrong lengths, a typecode mismatch, and `q >= 2^h`.
pub fn lms_signature(bytes: &[u8], spec: LmsSpec) -> Result<LmsSignatureRef<'_>> {
    if bytes.len() != tree_params(spec).signature_bytes() {
        return Err(Error::invalid_length(DETAIL_LENGTH));
    }
    let index = u32_be(bytes, 0);
    if u64::from(index) >= 1_u64.checked_shl(spec.height).unwrap_or(0) {
        return Err(Error::out_of_range(DETAIL_INDEX));
    }
    let ots_len = spec.ots.signature_bytes();
    let type_offset = 4_usize
        .checked_add(ots_len)
        .ok_or(Error::overflow(DETAIL_LENGTH))?;
    if u32_be(bytes, type_offset) != spec.lms_typecode {
        return Err(Error::invalid_argument(DETAIL_TYPE));
    }
    Ok(LmsSignatureRef {
        bytes,
        spec,
        index,
    })
}

/// Parses an HSS public key.
///
/// # Errors
///
/// Rejects a level count outside `1..=8` or a malformed nested key.
pub fn hss_public_key(bytes: &[u8]) -> Result<HssPublicKeyRef<'_>> {
    let levels = hss::levels(bytes)?;
    let top = lms_public_key(
        bytes
            .get(4..)
            .ok_or(Error::invalid_length(DETAIL_LENGTH))?,
    )?;
    if bytes.len() != 4_usize.saturating_add(top.bytes.len()) {
        return Err(Error::invalid_length(DETAIL_LENGTH));
    }
    Ok(HssPublicKeyRef {
        bytes,
        levels,
        top,
    })
}

/// Parses an HSS signature against an HSS public key.
///
/// # Errors
///
/// Rejects a level mismatch, truncated nested objects, and trailing bytes.
pub fn hss_signature<'a>(
    public_key: &HssPublicKeyRef<'a>,
    signature: &'a [u8],
) -> Result<HssSignatureRef<'a>> {
    let nspk = usize::try_from(u32_be(signature, 0))
        .map_err(|_| Error::invalid_argument(DETAIL_INDEX))?;
    if nspk
        .checked_add(1)
        .ok_or(Error::overflow(DETAIL_INDEX))?
        != public_key.levels
    {
        return Err(Error::invalid_argument(DETAIL_INDEX));
    }
    hss::parse(public_key.bytes, signature)?;
    Ok(HssSignatureRef { bytes: signature, nspk })
}

/// Reads the leaf index of an LMS signature without resolving parameters.
///
/// # Errors
///
/// Rejects a short buffer.
pub fn lms_signature_index(bytes: &[u8]) -> Result<u32> {
    if bytes.len() < 4 {
        return Err(Error::invalid_length(DETAIL_LENGTH));
    }
    Ok(u32_be(bytes, 0))
}

/// Reads the LMS typecode of a public key.
///
/// # Errors
///
/// Rejects a short buffer.
pub fn lms_public_key_typecode(bytes: &[u8]) -> Result<u32> {
    if bytes.len() < 8 {
        return Err(Error::invalid_length(DETAIL_LENGTH));
    }
    Ok(u32_be(bytes, 0))
}

/// Copies the identifier `I` out of an LMS public key.
///
/// # Errors
///
/// Rejects a short buffer.
pub fn lms_identifier(bytes: &[u8], out: &mut [u8; 16]) -> Result<()> {
    let id = slice(bytes, 8, 16).ok_or(Error::invalid_length(DETAIL_LENGTH))?;
    out.copy_from_slice(id);
    Ok(())
}
