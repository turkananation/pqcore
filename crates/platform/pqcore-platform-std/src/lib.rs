//! Host platform adapter: OS entropy and file-backed integrity measurement.
//!
//! On Unix-like hosts entropy comes from `/dev/urandom`. On Windows it comes
//! from `BCryptGenRandom` through
//! [`pqcore_entropy::WindowsCsprng`](pqcore_entropy::WindowsCsprng); the
//! Windows call is the only inventoried `unsafe` boundary in this crate. On
//! other platforms entropy returns
//! [`ErrorCode::Unsupported`](pqcore_types::error::ErrorCode::Unsupported).

#![cfg_attr(not(windows), forbid(unsafe_code))]

use std::fs::File;
use std::io::Read;
use std::path::Path;

use pqcore_drbg::EntropySource;
use pqcore_module::integrity::{INTEGRITY_DIGEST_BYTES, IntegrityRegion};
use pqcore_types::{Error, Result};

// The entropy adapter is only constructed on Windows. Keep the dependency
// referenced on other hosts so the manifest stays unconditional and the
// unused-crate-dependencies lint stays quiet.
#[cfg(not(windows))]
use pqcore_entropy as _;

const DETAIL_IO: u32 = 0x0A02;
#[cfg(unix)]
const DETAIL_ENTROPY: u32 = 0x0A01;
#[cfg(all(not(unix), not(windows)))]
const DETAIL_OS: u32 = 0x0A03;

fn io_error(error: &std::io::Error) -> Error {
    let detail = match error.raw_os_error() {
        Some(code) => u32::from_ne_bytes(code.to_ne_bytes()),
        None => DETAIL_IO,
    };
    Error::internal(detail)
}

#[cfg(windows)]
mod windows;

/// Entropy from the operating system.
pub struct OsEntropy {
    #[cfg(unix)]
    source: File,
    #[cfg(windows)]
    source: pqcore_entropy::WindowsCsprng<fn(&mut [u8]) -> Result<()>>,
}

impl OsEntropy {
    /// Opens the platform entropy source.
    ///
    /// # Errors
    ///
    /// Returns an error when the source cannot be opened, or
    /// [`ErrorCode::Unsupported`](pqcore_types::error::ErrorCode::Unsupported)
    /// on platforms without an OS entropy adapter.
    pub fn new() -> Result<Self> {
        #[cfg(unix)]
        {
            let source =
                File::open("/dev/urandom").map_err(|_| Error::entropy_failure(DETAIL_ENTROPY))?;
            Ok(Self { source })
        }
        #[cfg(windows)]
        {
            Ok(Self {
                source: pqcore_entropy::WindowsCsprng::new(
                    windows::fill as fn(&mut [u8]) -> Result<()>,
                ),
            })
        }
        #[cfg(all(not(unix), not(windows)))]
        {
            Err(Error::unsupported(DETAIL_OS))
        }
    }
}

impl EntropySource for OsEntropy {
    fn fill(&mut self, out: &mut [u8]) -> Result<()> {
        #[cfg(unix)]
        {
            let mut filled = 0_usize;
            while filled < out.len() {
                let target = out
                    .get_mut(filled..)
                    .ok_or(Error::internal(DETAIL_ENTROPY))?;
                let read = self.source.read(target).map_err(|error| io_error(&error))?;
                if read == 0 {
                    return Err(Error::entropy_failure(DETAIL_ENTROPY));
                }
                filled = filled.wrapping_add(read);
            }
            Ok(())
        }
        #[cfg(windows)]
        {
            self.source.fill(out)
        }
        #[cfg(all(not(unix), not(windows)))]
        {
            let _ = out;
            Err(Error::unsupported(DETAIL_OS))
        }
    }
}

/// Integrity region that streams a file from the filesystem.
pub struct FileIntegrityRegion {
    file: File,
    expected: [u8; INTEGRITY_DIGEST_BYTES],
}

impl FileIntegrityRegion {
    /// Opens `path` and binds the expected digest.
    ///
    /// # Errors
    ///
    /// Returns an error when the file cannot be opened.
    pub fn new(path: impl AsRef<Path>, expected: [u8; INTEGRITY_DIGEST_BYTES]) -> Result<Self> {
        let file = File::open(path).map_err(|error| io_error(&error))?;
        Ok(Self { file, expected })
    }
}

impl IntegrityRegion for FileIntegrityRegion {
    fn read(&mut self, out: &mut [u8]) -> Result<usize> {
        self.file.read(out).map_err(|error| io_error(&error))
    }

    fn expected_digest(&self) -> &[u8; INTEGRITY_DIGEST_BYTES] {
        &self.expected
    }
}
