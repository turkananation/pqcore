//! Cryptographic algorithm self-tests (CASTs).
//!
//! Each test compares an owned implementation against a published known
//! answer. A failure returns a typed error; the module turns that into the
//! terminal error state.

use pqcore_drbg::HmacDrbg;
use pqcore_hash::{Sha3_256, Sha256, Sha512, Shake128, hmac_sha256};
use pqcore_types::Result;
use pqcore_types::error::Error;

/// Number of CASTs run by [`run`].
pub const SELF_TEST_COUNT: u8 = 6;

const DETAIL_CAST: u32 = 0x0901;

/// Summary of a successful self-test run.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SelfTestReport {
    passed: u8,
}

impl SelfTestReport {
    /// Returns the number of passing CASTs.
    pub const fn passed(&self) -> u8 {
        self.passed
    }

    /// Returns `true` when every CAST passed.
    pub const fn all_passed(&self) -> bool {
        self.passed == SELF_TEST_COUNT
    }
}

fn ensure(condition: bool) -> Result<()> {
    if condition {
        Ok(())
    } else {
        Err(Error::self_test_failed(DETAIL_CAST))
    }
}

fn cast_sha256() -> Result<()> {
    let mut instance = Sha256::new();
    instance.update(b"abc")?;
    let digest = instance.digest()?;
    ensure(digest == SHA256_ABC)
}

fn cast_sha512() -> Result<()> {
    let mut instance = Sha512::new();
    instance.update(b"abc")?;
    let digest = instance.digest()?;
    ensure(digest == SHA512_ABC)
}

fn cast_sha3_256() -> Result<()> {
    let mut instance = Sha3_256::new()?;
    instance.update(b"abc")?;
    let digest = instance.digest()?;
    ensure(digest == SHA3_256_ABC)
}

fn cast_shake128() -> Result<()> {
    let mut instance = Shake128::new()?;
    instance.update(&[])?;
    let mut output = [0_u8; 32];
    instance.squeeze(&mut output)?;
    ensure(output == SHAKE128_EMPTY)
}

fn cast_hmac() -> Result<()> {
    let tag = hmac_sha256(b"key", b"The quick brown fox jumps over the lazy dog")?;
    ensure(tag == HMAC_SHA256)
}

fn cast_drbg() -> Result<()> {
    let mut entropy = [0_u8; 32];
    for (index, slot) in entropy.iter_mut().enumerate() {
        *slot = match u8::try_from(index) {
            Ok(value) => value,
            Err(_) => return Err(Error::self_test_failed(DETAIL_CAST)),
        };
    }
    let mut nonce = [0_u8; 16];
    for (index, slot) in nonce.iter_mut().enumerate() {
        *slot = match u8::try_from(index.wrapping_add(32)) {
            Ok(value) => value,
            Err(_) => return Err(Error::self_test_failed(DETAIL_CAST)),
        };
    }
    let mut drbg = HmacDrbg::new();
    drbg.instantiate(&entropy, &nonce, &[])?;
    let mut output = [0_u8; 32];
    drbg.generate(&mut output, &[])?;
    ensure(output == DRBG_OUTPUT)
}

/// Runs every CAST and reports how many passed.
///
/// # Errors
///
/// Returns [`ErrorCode::SelfTestFailed`] on the first mismatch.
///
/// [`ErrorCode::SelfTestFailed`]: pqcore_types::error::ErrorCode::SelfTestFailed
pub fn run() -> Result<SelfTestReport> {
    cast_sha256()?;
    cast_sha512()?;
    cast_sha3_256()?;
    cast_shake128()?;
    cast_hmac()?;
    cast_drbg()?;
    Ok(SelfTestReport {
        passed: SELF_TEST_COUNT,
    })
}

const SHA256_ABC: [u8; 32] = [
    0xBA, 0x78, 0x16, 0xBF, 0x8F, 0x01, 0xCF, 0xEA, 0x41, 0x41, 0x40, 0xDE, 0x5D, 0xAE, 0x22, 0x23,
    0xB0, 0x03, 0x61, 0xA3, 0x96, 0x17, 0x7A, 0x9C, 0xB4, 0x10, 0xFF, 0x61, 0xF2, 0x00, 0x15, 0xAD,
];

const SHA512_ABC: [u8; 64] = [
    0xDD, 0xAF, 0x35, 0xA1, 0x93, 0x61, 0x7A, 0xBA, 0xCC, 0x41, 0x73, 0x49, 0xAE, 0x20, 0x41, 0x31,
    0x12, 0xE6, 0xFA, 0x4E, 0x89, 0xA9, 0x7E, 0xA2, 0x0A, 0x9E, 0xEE, 0xE6, 0x4B, 0x55, 0xD3, 0x9A,
    0x21, 0x92, 0x99, 0x2A, 0x27, 0x4F, 0xC1, 0xA8, 0x36, 0xBA, 0x3C, 0x23, 0xA3, 0xFE, 0xEB, 0xBD,
    0x45, 0x4D, 0x44, 0x23, 0x64, 0x3C, 0xE8, 0x0E, 0x2A, 0x9A, 0xC9, 0x4F, 0xA5, 0x4C, 0xA4, 0x9F,
];

const SHA3_256_ABC: [u8; 32] = [
    0x3A, 0x98, 0x5D, 0xA7, 0x4F, 0xE2, 0x25, 0xB2, 0x04, 0x5C, 0x17, 0x2D, 0x6B, 0xD3, 0x90, 0xBD,
    0x85, 0x5F, 0x08, 0x6E, 0x3E, 0x9D, 0x52, 0x5B, 0x46, 0xBF, 0xE2, 0x45, 0x11, 0x43, 0x15, 0x32,
];

const SHAKE128_EMPTY: [u8; 32] = [
    0x7F, 0x9C, 0x2B, 0xA4, 0xE8, 0x8F, 0x82, 0x7D, 0x61, 0x60, 0x45, 0x50, 0x76, 0x05, 0x85, 0x3E,
    0xD7, 0x3B, 0x80, 0x93, 0xF6, 0xEF, 0xBC, 0x88, 0xEB, 0x1A, 0x6E, 0xAC, 0xFA, 0x66, 0xEF, 0x26,
];

const HMAC_SHA256: [u8; 32] = [
    0xF7, 0xBC, 0x83, 0xF4, 0x30, 0x53, 0x84, 0x24, 0xB1, 0x32, 0x98, 0xE6, 0xAA, 0x6F, 0xB1, 0x43,
    0xEF, 0x4D, 0x59, 0xA1, 0x49, 0x46, 0x17, 0x59, 0x97, 0x47, 0x9D, 0xBC, 0x2D, 0x1A, 0x3C, 0xD8,
];

const DRBG_OUTPUT: [u8; 32] = [
    0x0F, 0xFB, 0x80, 0x87, 0x5A, 0x3E, 0x90, 0x22, 0xA4, 0x94, 0x1A, 0x3F, 0xA1, 0xB0, 0xD3, 0x61,
    0x1D, 0xF1, 0x4E, 0x1C, 0xF6, 0x51, 0xA7, 0x3C, 0xE9, 0x22, 0x9B, 0x9F, 0x3A, 0xD5, 0x68, 0x87,
];
