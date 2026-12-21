//! Executable adapter for the entropy callback contract in `pqcore-abi`.
//!
//! The shared contract crate is `forbid(unsafe_code)`, so the one operation
//! that calls a foreign function pointer lives here, where the safety
//! obligation can be documented and reviewed. Health testing, conditioning,
//! and latching stay in `pqcore-entropy`.

use pqcore_abi::{ENTROPY_CALLBACK_OK, EntropyCallbackDescriptor, EntropyCallbackError};
use pqcore_secret::zeroize_volatile;
use pqcore_types::traits::Entropy;
use pqcore_types::{Error, Result};

const DETAIL_DESCRIPTOR: u32 = 0x1201;

/// Entropy source backed by a platform C callback.
///
/// The output buffer is volatile-zeroized on every failure, including a
/// callback that wrote bytes before reporting an error. A successful call is
/// passed through unchanged; the callback's bytes are raw and must still go
/// through `pqcore-entropy`'s checked adapter before they seed anything.
pub struct CallbackEntropy {
    descriptor: EntropyCallbackDescriptor,
}

impl CallbackEntropy {
    /// Wraps a callback descriptor.
    ///
    /// An empty descriptor is rejected; `out_len == 0` requests are accepted
    /// later without calling the callback.
    ///
    /// # Safety
    ///
    /// The caller must ensure that, for as long as this value lives:
    ///
    /// - `descriptor.fill`, when present, follows the callback contract in
    ///   `pqcore_abi::entropy` and never unwinds across the FFI boundary;
    /// - `descriptor.context` is valid for every invocation of that callback;
    /// - the callback writes exactly `out_len` bytes on success and does not
    ///   retain the pointer afterwards.
    pub unsafe fn new(descriptor: EntropyCallbackDescriptor) -> Result<Self> {
        descriptor
            .validate()
            .map_err(|_| Error::invalid_argument(DETAIL_DESCRIPTOR))?;
        Ok(Self { descriptor })
    }

    /// Returns the wrapped descriptor.
    pub const fn descriptor(&self) -> EntropyCallbackDescriptor {
        self.descriptor
    }
}

impl Entropy for CallbackEntropy {
    fn fill(&mut self, out: &mut [u8]) -> Result<()> {
        let Some(callback) = self.descriptor.fill else {
            zeroize_volatile(out);
            return Err(Error::invalid_argument(DETAIL_DESCRIPTOR));
        };
        if out.is_empty() {
            return Ok(());
        }
        // SAFETY: `CallbackEntropy::new` guarantees that the callback follows
        // the pqcore-abi contract for this context, and `out` is a live slice
        // valid for `out.len()` writes for the duration of the call.
        let status = unsafe { callback(self.descriptor.context, out.as_mut_ptr(), out.len()) };
        if status == ENTROPY_CALLBACK_OK {
            return Ok(());
        }
        zeroize_volatile(out);
        Err(Error::entropy_failure(
            EntropyCallbackError::new(status).detail(),
        ))
    }
}
