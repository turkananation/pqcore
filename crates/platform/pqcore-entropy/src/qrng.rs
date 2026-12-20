//! Transport-agnostic adapter for ID Quantique QRNG devices.
//!
//! The register map, bus, and measurement head are vendor- and board-specific
//! and stay behind [`QrngTransport`]. This crate has only been exercised with
//! a mock transport; no silicon or vendor driver validation is claimed.

use pqcore_secret::zeroize_volatile;
use pqcore_types::error::{Error, Result};

use crate::checked::RawEntropySource;

const DETAIL_STATUS: u32 = 0x0E10;
const DETAIL_READ: u32 = 0x0E11;
const DETAIL_SHORT: u32 = 0x0E12;
const DETAIL_STARTUP: u32 = 0x0E13;
const DETAIL_LATCHED: u32 = 0x0E14;
const MAX_CHUNK_BYTES: usize = 64;

/// Device health status reported by a QRNG transport.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct QrngStatus {
    /// Whether the device is initialized and ready to produce samples.
    pub ready: bool,
    /// Vendor-defined error or health flags; zero means healthy.
    pub error_flags: u32,
}

impl QrngStatus {
    /// Returns `true` only for a ready device with no error flags.
    pub const fn is_healthy(self) -> bool {
        self.ready && self.error_flags == 0
    }
}

/// Transport contract for an ID Quantique QRNG device.
///
/// Implementations live in board- or OS-specific drivers and map vendor
/// status registers and read commands into this interface. They must report
/// device faults through typed errors and must never block indefinitely.
pub trait QrngTransport {
    /// Reads the current device health status.
    ///
    /// # Errors
    ///
    /// Returns a typed error when the status query fails.
    fn status(&mut self) -> Result<QrngStatus>;

    /// Reads raw QRNG bytes into `out` and returns how many were written.
    ///
    /// A return of zero means no progress; a partial read is permitted.
    ///
    /// # Errors
    ///
    /// Returns a typed error when the device read fails.
    fn read_raw(&mut self, out: &mut [u8]) -> Result<usize>;
}

/// Health-gated, fail-latched adapter over an ID Quantique QRNG transport.
///
/// [`IdQuantiqueQrng::startup`] must succeed before raw reads are allowed.
/// Status is checked before and after every chunk read. Any status, transport,
/// short-read, or oversize-read failure latches permanently and makes all
/// later calls fail closed.
pub struct IdQuantiqueQrng<T: QrngTransport> {
    transport: T,
    started: bool,
    latched: bool,
}

impl<T: QrngTransport> IdQuantiqueQrng<T> {
    /// Wraps a device transport. The adapter starts unstarted and unlatched.
    pub const fn new(transport: T) -> Self {
        Self {
            transport,
            started: false,
            latched: false,
        }
    }

    /// Returns whether startup has completed.
    pub const fn is_started(&self) -> bool {
        self.started
    }

    /// Returns whether a failure has been latched.
    pub const fn is_latched(&self) -> bool {
        self.latched
    }

    /// Returns a shared view of the wrapped transport for inspection.
    pub const fn transport(&self) -> &T {
        &self.transport
    }

    /// Verifies device health and enables raw reads.
    ///
    /// # Errors
    ///
    /// Rejects a latched adapter or an unhealthy or unreachable device.
    pub fn startup(&mut self) -> Result<()> {
        if self.latched {
            return Err(Error::entropy_failure(DETAIL_LATCHED));
        }
        if self.started {
            return Ok(());
        }
        self.check_status()?;
        self.started = true;
        Ok(())
    }

    /// Reads raw bytes in bounded chunks with status checks around each read.
    ///
    /// # Errors
    ///
    /// Rejects reads before startup, latched adapters, status failures,
    /// transport errors, zero-length reads, and oversize read counts. On any
    /// error `out` is volatile-zeroized so partial raw entropy is not left
    /// behind for the caller.
    pub fn fill_raw(&mut self, out: &mut [u8]) -> Result<()> {
        let result = self.fill_raw_inner(out);
        if result.is_err() {
            zeroize_volatile(out);
        }
        result
    }

    fn fill_raw_inner(&mut self, out: &mut [u8]) -> Result<()> {
        self.ensure_operational()?;
        if out.is_empty() {
            return Ok(());
        }
        let mut offset = 0_usize;
        while offset < out.len() {
            let remaining = out.len().saturating_sub(offset);
            let chunk_length = remaining.min(MAX_CHUNK_BYTES);
            let end = match offset.checked_add(chunk_length) {
                Some(end) => end,
                None => {
                    let error = Error::overflow(DETAIL_READ);
                    return Err(self.latch(error));
                }
            };
            let target = match out.get_mut(offset..end) {
                Some(target) => target,
                None => {
                    let error = Error::internal(DETAIL_READ);
                    return Err(self.latch(error));
                }
            };
            self.check_status()?;
            let read = match self.transport.read_raw(target) {
                Ok(read) => read,
                Err(_) => {
                    let error = Error::entropy_failure(DETAIL_READ);
                    return Err(self.latch(error));
                }
            };
            if read == 0 {
                let error = Error::entropy_failure(DETAIL_SHORT);
                return Err(self.latch(error));
            }
            if read > target.len() {
                let error = Error::entropy_failure(DETAIL_READ);
                return Err(self.latch(error));
            }
            offset = match offset.checked_add(read) {
                Some(next) => next,
                None => {
                    let error = Error::overflow(DETAIL_READ);
                    return Err(self.latch(error));
                }
            };
            self.check_status()?;
        }
        Ok(())
    }

    fn ensure_operational(&self) -> Result<()> {
        if self.latched {
            return Err(Error::entropy_failure(DETAIL_LATCHED));
        }
        if !self.started {
            return Err(Error::invalid_state(DETAIL_STARTUP));
        }
        Ok(())
    }

    fn check_status(&mut self) -> Result<()> {
        match self.transport.status() {
            Ok(status) if status.is_healthy() => Ok(()),
            Ok(_) => {
                let error = Error::entropy_failure(DETAIL_STATUS);
                Err(self.latch(error))
            }
            Err(_) => {
                let error = Error::entropy_failure(DETAIL_STATUS);
                Err(self.latch(error))
            }
        }
    }

    fn latch(&mut self, error: Error) -> Error {
        self.latched = true;
        error
    }
}

impl<T: QrngTransport> RawEntropySource for IdQuantiqueQrng<T> {
    fn fill_raw(&mut self, out: &mut [u8]) -> Result<()> {
        IdQuantiqueQrng::fill_raw(self, out)
    }
}
