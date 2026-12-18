//! Host platform adapter: OS entropy and file-backed integrity measurement.
//!
//! This adapter targets Unix-like hosts. On other platforms entropy returns
//! [`ErrorCode::Unsupported`](pqcore_types::error::ErrorCode::Unsupported).

#![forbid(unsafe_code)]

use std::fs::File;
use std::io::Read;
use std::path::Path;

use pqcore_drbg::EntropySource;
use pqcore_module::integrity::{INTEGRITY_DIGEST_BYTES, IntegrityRegion};
use pqcore_types::{Error, Result};

const DETAIL_ENTROPY: u32 = 0x0A01;
const DETAIL_IO: u32 = 0x0A02;
#[cfg(not(unix))]
const DETAIL_OS: u32 = 0x0A03;

fn io_error(error: &std::io::Error) -> Error {
    let detail = match error.raw_os_error() {
        Some(code) => u32::from_ne_bytes(code.to_ne_bytes()),
        None => DETAIL_IO,
    };
    Error::internal(detail)
}

/// Entropy from the operating system.
pub struct OsEntropy {
    #[cfg(unix)]
    source: File,
}

impl OsEntropy {
    /// Opens the platform entropy source.
    ///
    /// # Errors
    ///
    /// Returns an error when the source cannot be opened.
    pub fn new() -> Result<Self> {
        #[cfg(unix)]
        {
            let source =
                File::open("/dev/urandom").map_err(|_| Error::entropy_failure(DETAIL_ENTROPY))?;
            Ok(Self { source })
        }
        #[cfg(not(unix))]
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
        #[cfg(not(unix))]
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

#[cfg(test)]
mod tests {
    use super::OsEntropy;
    use pqcore_drbg::EntropySource;

    // REQ: PQC-PORT-006
    #[test]
    fn os_entropy_fills_buffers() -> pqcore_types::Result<()> {
        let mut source = OsEntropy::new()?;
        let mut first = [0_u8; 32];
        let mut second = [0_u8; 32];
        source.fill(&mut first)?;
        source.fill(&mut second)?;
        assert_ne!(first, second);
        assert!(first.iter().any(|byte| *byte != 0));
        Ok(())
    }
}
