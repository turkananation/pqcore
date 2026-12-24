//! Section-level software integrity measurement.
//!
//! The measured image is the set of executable sections of the running ELF
//! image, in section-header order, each framed as
//! `u64be(offset) || u64be(size) || contents` after a domain tag. The expected
//! digest is embedded at build time (`PQCORE_INTEGRITY_DIGEST`), so a caller
//! cannot supply it. Embedding the digest in a non-executable section does not
//! change the measurement, which avoids the self-reference problem of a
//! whole-image digest.
//!
//! Trust model: the digest is an attestation produced by the build/deployment
//! pipeline, not a cryptographic signature. The CMVP-accepted mechanism
//! (whether the digest is signed, and by which key) is still open decision
//! D-P4; this module defines exactly what is measured, when, and how it fails.
//!
//! Only little-endian ELF32/ELF64 images are measured. Other formats, and any
//! malformed image, fail closed.

use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

use pqcore_hash::Sha256;
use pqcore_module::integrity::{INTEGRITY_DIGEST_BYTES, IntegrityRegion};
use pqcore_types::{Error, Result};

const DETAIL_INTEGRITY: u32 = 0x1304;

const ELF_MAGIC: [u8; 4] = [0x7F, b'E', b'L', b'F'];
const ELF_CLASS_32: u8 = 1;
const ELF_CLASS_64: u8 = 2;
const ELF_DATA_LSB: u8 = 1;
const SECTION_FLAG_EXEC: u64 = 0x4;
const SECTION_TYPE_NOBITS: u32 = 8;

/// Domain tag for the measured stream.
const DOMAIN: &[u8] = b"PQCore-ELF-EXEC-v1";

/// Expected digest of the measured image, embedded at build time (hex).
///
/// The deployment pipeline measures the final artifact and rebuilds with this
/// value. An empty value makes the embedded check fail closed.
pub const EMBEDDED_INTEGRITY_DIGEST: &str = env!("PQCORE_INTEGRITY_DIGEST");

/// One executable section of the image.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Section {
    offset: u64,
    size: u64,
}

impl Section {
    /// File offset of the section contents.
    pub const fn offset(self) -> u64 {
        self.offset
    }

    /// Length of the section contents.
    pub const fn size(self) -> u64 {
        self.size
    }
}

fn u16_at(image: &[u8], offset: usize) -> Result<u16> {
    let end = offset
        .checked_add(2)
        .ok_or(Error::internal(DETAIL_INTEGRITY))?;
    let bytes = image
        .get(offset..end)
        .ok_or(Error::internal(DETAIL_INTEGRITY))?;
    let array: [u8; 2] = bytes
        .try_into()
        .map_err(|_| Error::internal(DETAIL_INTEGRITY))?;
    Ok(u16::from_le_bytes(array))
}

fn u32_at(image: &[u8], offset: usize) -> Result<u32> {
    let end = offset
        .checked_add(4)
        .ok_or(Error::internal(DETAIL_INTEGRITY))?;
    let bytes = image
        .get(offset..end)
        .ok_or(Error::internal(DETAIL_INTEGRITY))?;
    let array: [u8; 4] = bytes
        .try_into()
        .map_err(|_| Error::internal(DETAIL_INTEGRITY))?;
    Ok(u32::from_le_bytes(array))
}

fn u64_at(image: &[u8], offset: usize) -> Result<u64> {
    let end = offset
        .checked_add(8)
        .ok_or(Error::internal(DETAIL_INTEGRITY))?;
    let bytes = image
        .get(offset..end)
        .ok_or(Error::internal(DETAIL_INTEGRITY))?;
    let array: [u8; 8] = bytes
        .try_into()
        .map_err(|_| Error::internal(DETAIL_INTEGRITY))?;
    Ok(u64::from_le_bytes(array))
}

fn to_usize(value: u64) -> Result<usize> {
    usize::try_from(value).map_err(|_| Error::internal(DETAIL_INTEGRITY))
}

/// Returns the executable, non-empty, non-`NOBITS` sections in header order.
///
/// # Errors
///
/// Rejects a non-ELF, non-little-endian, truncated, or out-of-range image.
#[allow(clippy::too_many_lines)]
pub fn executable_sections(image: &[u8]) -> Result<Vec<Section>> {
    if image.get(..4) != Some(&ELF_MAGIC[..]) {
        return Err(Error::unsupported(DETAIL_INTEGRITY));
    }
    let class = image
        .get(4)
        .copied()
        .ok_or(Error::internal(DETAIL_INTEGRITY))?;
    let data = image
        .get(5)
        .copied()
        .ok_or(Error::internal(DETAIL_INTEGRITY))?;
    if data != ELF_DATA_LSB {
        return Err(Error::unsupported(DETAIL_INTEGRITY));
    }
    let (table, entry_size, count) = match class {
        ELF_CLASS_64 => (
            u64_at(image, 0x28)?,
            u16_at(image, 0x3A)?,
            u16_at(image, 0x3C)?,
        ),
        ELF_CLASS_32 => (
            u64::from(u32_at(image, 0x20)?),
            u16_at(image, 0x2E)?,
            u16_at(image, 0x30)?,
        ),
        _ => return Err(Error::unsupported(DETAIL_INTEGRITY)),
    };
    let entry_size = usize::from(entry_size);
    if entry_size == 0 {
        return Err(Error::internal(DETAIL_INTEGRITY));
    }
    let table = to_usize(table)?;
    let mut sections = Vec::new();
    for position in 0..usize::from(count) {
        let base = table
            .checked_add(
                position
                    .checked_mul(entry_size)
                    .ok_or(Error::internal(DETAIL_INTEGRITY))?,
            )
            .ok_or(Error::internal(DETAIL_INTEGRITY))?;
        let kind = u32_at(
            image,
            base.checked_add(4)
                .ok_or(Error::internal(DETAIL_INTEGRITY))?,
        )?;
        let (flags, offset, size) = match class {
            ELF_CLASS_64 => (
                u64_at(
                    image,
                    base.checked_add(8)
                        .ok_or(Error::internal(DETAIL_INTEGRITY))?,
                )?,
                u64_at(
                    image,
                    base.checked_add(24)
                        .ok_or(Error::internal(DETAIL_INTEGRITY))?,
                )?,
                u64_at(
                    image,
                    base.checked_add(32)
                        .ok_or(Error::internal(DETAIL_INTEGRITY))?,
                )?,
            ),
            _ => (
                u64::from(u32_at(
                    image,
                    base.checked_add(8)
                        .ok_or(Error::internal(DETAIL_INTEGRITY))?,
                )?),
                u64::from(u32_at(
                    image,
                    base.checked_add(16)
                        .ok_or(Error::internal(DETAIL_INTEGRITY))?,
                )?),
                u64::from(u32_at(
                    image,
                    base.checked_add(20)
                        .ok_or(Error::internal(DETAIL_INTEGRITY))?,
                )?),
            ),
        };
        if kind == SECTION_TYPE_NOBITS || size == 0 || flags & SECTION_FLAG_EXEC == 0 {
            continue;
        }
        let start = to_usize(offset)?;
        let end = start
            .checked_add(to_usize(size)?)
            .ok_or(Error::internal(DETAIL_INTEGRITY))?;
        image
            .get(start..end)
            .ok_or(Error::internal(DETAIL_INTEGRITY))?;
        sections.push(Section { offset, size });
    }
    Ok(sections)
}

/// Hashes the measured stream for `sections` of `image`.
///
/// # Errors
///
/// Rejects a section outside the image or a hash failure.
pub fn measure_sections(
    image: &[u8],
    sections: &[Section],
) -> Result<[u8; INTEGRITY_DIGEST_BYTES]> {
    let mut hasher = Sha256::new();
    hasher.update(DOMAIN)?;
    for section in sections {
        hasher.update(&section.offset.to_be_bytes())?;
        hasher.update(&section.size.to_be_bytes())?;
        let start = to_usize(section.offset)?;
        let end = start
            .checked_add(to_usize(section.size)?)
            .ok_or(Error::internal(DETAIL_INTEGRITY))?;
        hasher.update(
            image
                .get(start..end)
                .ok_or(Error::internal(DETAIL_INTEGRITY))?,
        )?;
    }
    hasher.digest()
}

/// Measures the executable sections of an ELF image.
///
/// # Errors
///
/// Rejects an unsupported or malformed image.
pub fn measure_executable_sections(image: &[u8]) -> Result<[u8; INTEGRITY_DIGEST_BYTES]> {
    let sections = executable_sections(image)?;
    if sections.is_empty() {
        return Err(Error::unsupported(DETAIL_INTEGRITY));
    }
    measure_sections(image, &sections)
}

/// Decodes the build-time embedded digest, failing closed when absent.
///
/// # Errors
///
/// Returns `NotInitialized` when the build did not provision a digest and
/// `InvalidArgument` when it is not 64 hexadecimal characters.
pub fn embedded_digest() -> Result<[u8; INTEGRITY_DIGEST_BYTES]> {
    let text = EMBEDDED_INTEGRITY_DIGEST.as_bytes();
    if text.len() != 64 {
        return Err(Error::not_initialized(DETAIL_INTEGRITY));
    }
    let mut digest = [0_u8; INTEGRITY_DIGEST_BYTES];
    let (pairs, _) = text.as_chunks::<2>();
    for (slot, pair) in digest.iter_mut().zip(pairs) {
        let high = pair
            .first()
            .copied()
            .and_then(hex_nibble)
            .ok_or(Error::invalid_argument(DETAIL_INTEGRITY))?;
        let low = pair
            .get(1)
            .copied()
            .and_then(hex_nibble)
            .ok_or(Error::invalid_argument(DETAIL_INTEGRITY))?;
        *slot = high.wrapping_shl(4) | low;
    }
    Ok(digest)
}

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte.wrapping_sub(b'0')),
        b'a'..=b'f' => Some(byte.wrapping_sub(b'a').wrapping_add(10)),
        b'A'..=b'F' => Some(byte.wrapping_sub(b'A').wrapping_add(10)),
        _ => None,
    }
}

/// Integrity region that streams the executable sections of a file.
///
/// The stream is byte-identical to the input of [`measure_sections`].
pub struct SectionIntegrityRegion {
    file: File,
    expected: [u8; INTEGRITY_DIGEST_BYTES],
    sections: Vec<Section>,
    domain: usize,
    section: usize,
    position: u64,
    framing: [u8; 16],
    framed: usize,
}

impl SectionIntegrityRegion {
    /// Opens `path` and measures its executable sections against `expected`.
    ///
    /// # Errors
    ///
    /// Rejects an unreadable or unsupported image.
    pub fn from_path(path: &Path, expected: [u8; INTEGRITY_DIGEST_BYTES]) -> Result<Self> {
        let image = std::fs::read(path).map_err(|_| Error::internal(DETAIL_INTEGRITY))?;
        let sections = executable_sections(&image)?;
        if sections.is_empty() {
            return Err(Error::unsupported(DETAIL_INTEGRITY));
        }
        let file = File::open(path).map_err(|_| Error::internal(DETAIL_INTEGRITY))?;
        let mut region = Self {
            file,
            expected,
            sections,
            domain: 0,
            section: 0,
            position: 0,
            framing: [0; 16],
            framed: 0,
        };
        region.start_section()?;
        Ok(region)
    }

    /// Opens the running image with the build-time embedded digest.
    ///
    /// # Errors
    ///
    /// Rejects an unavailable process image or an unprovisioned digest.
    pub fn own_image() -> Result<Self> {
        let path = std::env::current_exe().map_err(|_| Error::internal(DETAIL_INTEGRITY))?;
        Self::from_path(&path, embedded_digest()?)
    }

    fn start_section(&mut self) -> Result<()> {
        self.framing = [0; 16];
        self.framed = 0;
        self.position = 0;
        let Some(section) = self.sections.get(self.section).copied() else {
            self.framed = self.framing.len();
            return Ok(());
        };
        let (head, tail) = self.framing.split_at_mut(8);
        head.copy_from_slice(&section.offset.to_be_bytes());
        tail.copy_from_slice(&section.size.to_be_bytes());
        Ok(())
    }

    fn advance_section(&mut self) -> Result<()> {
        self.section = self
            .section
            .checked_add(1)
            .ok_or(Error::internal(DETAIL_INTEGRITY))?;
        self.start_section()
    }
}

impl IntegrityRegion for SectionIntegrityRegion {
    #[allow(clippy::too_many_lines)]
    fn read(&mut self, out: &mut [u8]) -> Result<usize> {
        let mut written = 0_usize;
        while written < out.len() {
            if self.domain < DOMAIN.len() {
                let source = DOMAIN
                    .get(self.domain..)
                    .ok_or(Error::internal(DETAIL_INTEGRITY))?;
                let target = out
                    .get_mut(written..)
                    .ok_or(Error::internal(DETAIL_INTEGRITY))?;
                let take = source.len().min(target.len());
                target
                    .get_mut(..take)
                    .ok_or(Error::internal(DETAIL_INTEGRITY))?
                    .copy_from_slice(
                        source
                            .get(..take)
                            .ok_or(Error::internal(DETAIL_INTEGRITY))?,
                    );
                self.domain = self.domain.saturating_add(take);
                written = written.saturating_add(take);
                continue;
            }
            let section = match self.sections.get(self.section).copied() {
                Some(section) => section,
                None => break,
            };
            if self.framed < self.framing.len() {
                let source = self
                    .framing
                    .get(self.framed..)
                    .ok_or(Error::internal(DETAIL_INTEGRITY))?;
                let target = out
                    .get_mut(written..)
                    .ok_or(Error::internal(DETAIL_INTEGRITY))?;
                let take = source.len().min(target.len());
                target
                    .get_mut(..take)
                    .ok_or(Error::internal(DETAIL_INTEGRITY))?
                    .copy_from_slice(
                        source
                            .get(..take)
                            .ok_or(Error::internal(DETAIL_INTEGRITY))?,
                    );
                self.framed = self.framed.saturating_add(take);
                written = written.saturating_add(take);
                continue;
            }
            let remaining = section.size.saturating_sub(self.position);
            if remaining == 0 {
                self.advance_section()?;
                continue;
            }
            let available = u64::try_from(out.len().saturating_sub(written))
                .map_err(|_| Error::internal(DETAIL_INTEGRITY))?;
            let take = remaining.min(available);
            let take_usize = to_usize(take)?;
            self.file
                .seek(SeekFrom::Start(
                    section.offset.saturating_add(self.position),
                ))
                .map_err(|_| Error::internal(DETAIL_INTEGRITY))?;
            let target = out
                .get_mut(written..written.saturating_add(take_usize))
                .ok_or(Error::internal(DETAIL_INTEGRITY))?;
            self.file
                .read_exact(target)
                .map_err(|_| Error::internal(DETAIL_INTEGRITY))?;
            self.position = self.position.saturating_add(take);
            written = written.saturating_add(take_usize);
        }
        Ok(written)
    }

    fn expected_digest(&self) -> &[u8; INTEGRITY_DIGEST_BYTES] {
        &self.expected
    }
}

#[cfg(test)]
#[allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing
)]
mod tests {
    use super::{
        SectionIntegrityRegion, embedded_digest, executable_sections, measure_executable_sections,
    };
    use pqcore_module::Module;
    use pqcore_module::integrity::IntegrityRegion;
    use pqcore_types::Result;

    /// Builds a minimal little-endian ELF64 with three sections.
    fn synthetic_elf(text: &[u8], data: &[u8], init: &[u8]) -> Vec<u8> {
        let header = 64_usize;
        let entry = 64_usize;
        let table = header;
        let contents = header + entry * 3;
        let mut image = vec![0_u8; contents + text.len() + data.len() + init.len()];
        image[..4].copy_from_slice(&[0x7F, b'E', b'L', b'F']);
        image[4] = 2; // ELFCLASS64
        image[5] = 1; // little-endian
        image[0x28..0x30].copy_from_slice(&u64::try_from(table).unwrap().to_le_bytes());
        image[0x3A..0x3C].copy_from_slice(&u16::try_from(entry).unwrap().to_le_bytes());
        image[0x3C..0x3E].copy_from_slice(&3_u16.to_le_bytes());
        let mut offset = contents;
        let sections: [(&[u8], u64); 3] = [(text, 0x4), (data, 0x1), (init, 0x4)];
        for (position, (content, flags)) in sections.iter().enumerate() {
            let base = table + position * entry;
            image[base + 4..base + 8].copy_from_slice(&1_u32.to_le_bytes());
            image[base + 8..base + 16].copy_from_slice(&flags.to_le_bytes());
            image[base + 24..base + 32]
                .copy_from_slice(&u64::try_from(offset).unwrap().to_le_bytes());
            image[base + 32..base + 40]
                .copy_from_slice(&u64::try_from(content.len()).unwrap().to_le_bytes());
            image[offset..offset + content.len()].copy_from_slice(content);
            offset += content.len();
        }
        image
    }

    #[test]
    fn only_executable_sections_are_measured() -> Result<()> {
        let image = synthetic_elf(b"text", b"data", b"init");
        let sections = executable_sections(&image)?;
        assert_eq!(sections.len(), 2);
        let baseline = measure_executable_sections(&image)?;

        let mut rodata_changed = image.clone();
        if let Some(byte) = rodata_changed.get_mut(64 + 64 + 64 + 4) {
            *byte ^= 1;
        }
        assert_eq!(
            measure_executable_sections(&rodata_changed)?,
            baseline,
            "non-executable contents are outside the measured image"
        );

        let mut text_changed = image;
        if let Some(byte) = text_changed.get_mut(64 + 64 * 3) {
            *byte ^= 1;
        }
        assert_ne!(
            measure_executable_sections(&text_changed)?,
            baseline,
            "executable contents are measured"
        );
        Ok(())
    }

    #[test]
    fn streaming_region_matches_the_measurement() -> Result<()> {
        let image = synthetic_elf(b"text", b"data", b"init");
        let expected = measure_executable_sections(&image)?;
        let path = std::env::temp_dir().join(format!(
            "pqcore-integrity-{}-{:?}.elf",
            std::process::id(),
            std::thread::current().id()
        ));
        std::fs::write(&path, &image).expect("write image");
        let mut region = SectionIntegrityRegion::from_path(&path, expected)?;
        let mut streamed = Vec::new();
        let mut chunk = [0_u8; 7];
        loop {
            let read = region.read(&mut chunk)?;
            if read == 0 {
                break;
            }
            streamed.extend_from_slice(chunk.get(..read).unwrap_or(&[]));
        }
        assert_eq!(streamed, {
            let sections = executable_sections(&image)?;
            let mut expected_stream = Vec::new();
            expected_stream.extend_from_slice(super::DOMAIN);
            for section in sections {
                expected_stream.extend_from_slice(&section.offset().to_be_bytes());
                expected_stream.extend_from_slice(&section.size().to_be_bytes());
                let start = usize::try_from(section.offset()).unwrap();
                let end = start + usize::try_from(section.size()).unwrap();
                expected_stream.extend_from_slice(&image[start..end]);
            }
            expected_stream
        });

        let mut module = Module::new();
        let mut region = SectionIntegrityRegion::from_path(&path, expected)?;
        module.integrity_check(&mut region)?;
        std::fs::remove_file(&path).ok();
        Ok(())
    }

    #[test]
    fn running_image_parses_and_embedded_digest_fails_closed() -> Result<()> {
        let path = std::env::current_exe().expect("current exe");
        let image = std::fs::read(path).expect("read self");
        if image.starts_with(&super::ELF_MAGIC) {
            let sections = executable_sections(&image)?;
            assert!(
                !sections.is_empty(),
                "a real ELF binary has executable sections"
            );
            let first = measure_executable_sections(&image)?;
            let second = measure_executable_sections(&image)?;
            assert_eq!(first, second, "measurement is deterministic");
        } else {
            // The documented contract is ELF-only measurement: any other
            // executable format (PE on Windows, Mach-O on macOS) must fail
            // closed rather than being measured as if it were ELF.
            let error =
                executable_sections(&image).expect_err("non-ELF running images must be rejected");
            assert_eq!(error.code(), pqcore_types::ErrorCode::Unsupported);
            assert!(measure_executable_sections(&image).is_err());
        }
        assert!(
            embedded_digest().is_err(),
            "the test build does not provision PQCORE_INTEGRITY_DIGEST"
        );
        Ok(())
    }

    #[test]
    fn malformed_images_fail_closed() {
        assert!(measure_executable_sections(b"not an elf").is_err());
        assert!(measure_executable_sections(&[]).is_err());
        let mut truncated = vec![0_u8; 64];
        truncated[..4].copy_from_slice(&[0x7F, b'E', b'L', b'F']);
        truncated[4] = 2;
        truncated[5] = 1;
        assert!(measure_executable_sections(&truncated).is_err());
        let image = synthetic_elf(b"text", b"data", b"init");
        assert!(
            super::measure_sections(
                &image,
                &[super::Section {
                    offset: u64::MAX,
                    size: 1
                }]
            )
            .is_err()
        );
    }
}
