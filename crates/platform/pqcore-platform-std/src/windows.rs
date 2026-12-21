//! Minimal Windows CNG boundary for the OS CSPRNG.
//!
//! This is the only `unsafe` code in `pqcore-platform-std`. The crate is a
//! platform adapter outside the PQCore cryptographic boundary; the call is
//! inventoried in `scripts/check-unsafe.sh`.

use pqcore_types::{Error, Result};

const DETAIL_WINDOWS: u32 = 0x0A04;
const BCRYPT_USE_SYSTEM_PREFERRED_RNG: u32 = 0x0000_0002;

#[link(name = "bcrypt")]
unsafe extern "system" {
    fn BCryptGenRandom(
        algorithm: *mut core::ffi::c_void,
        buffer: *mut u8,
        length: u32,
        flags: u32,
    ) -> i32;
}

/// Fills `out` from the Windows system-preferred CSPRNG.
pub(crate) fn fill(out: &mut [u8]) -> Result<()> {
    let length = u32::try_from(out.len()).map_err(|_| Error::invalid_length(DETAIL_WINDOWS))?;
    // SAFETY: `out` is a valid writable buffer for `length` bytes, the
    // algorithm handle is null because BCRYPT_USE_SYSTEM_PREFERRED_RNG selects
    // the system RNG, and the flags value is the documented constant.
    // BCryptGenRandom has no other preconditions.
    let status = unsafe {
        BCryptGenRandom(
            core::ptr::null_mut(),
            out.as_mut_ptr(),
            length,
            BCRYPT_USE_SYSTEM_PREFERRED_RNG,
        )
    };
    if status == 0 {
        Ok(())
    } else {
        Err(Error::entropy_failure(DETAIL_WINDOWS))
    }
}
