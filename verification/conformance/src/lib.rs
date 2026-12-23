//! Cross-repository conformance for the PQCore software stack.
//!
//! This crate is deliberately outside the root workspace: it depends on the
//! `pqverify`, `pqforge_hal`, `pqfoundry` and `pqfirmware` checkouts next to
//! `pqcore` and exists to catch ABI or protocol drift between repositories. It
//! is conformance evidence only - not validation, not certification, and every
//! registry row stays `draft`.
//!
//! It checks six contracts:
//!
//! - every repository's C ABI version function reports the same version;
//! - the wire/frame protocol constants agree with that ABI version;
//! - all four public C headers compile together in one translation unit;
//! - the PQFirmware C++ image header and `pqfoundry-image` agree on the PQFW
//!   image layout, magic, version, algorithm ids and descriptor constants;
//! - `pqverify-core`'s transcript digest equals an independent SHA3-256 chain
//!   rebuilt with `pqcore-hash`;
//! - `pqforge_hal` accelerator capabilities report the shared ABI version and
//!   the ML-KEM, ML-DSA and SLH-DSA family bits.

// The extern declarations below are the only references to these crates at
// link time, so name them here to keep Cargo from eliding them as unused
// dependencies. The `_` imports add no items to this crate's API.
#[allow(unused_imports)]
mod linkage {
    use pqcore_abi as _;
    use pqcore_ffi as _;
    use pqforge_hal_ffi as _;
    use pqfoundry_ffi as _;
    use pqfoundry_wire as _;
    use pqverify_core as _;
    use pqverify_ffi as _;
}

// The C ABI version functions of the four repositories. They are used by the
// test target; the library target declares them so `cargo test` links one
// binary that contains all four.
#[allow(dead_code)]
unsafe extern "C" {
    fn pqcore_abi_version() -> u32;
    fn pqverify_abi_version() -> u32;
    fn pqforge_hal_abi_version() -> u32;
    fn pqfoundry_abi_version() -> u32;
}

// PQFirmware boot image header constants, exported by c/pqfw_image_header.cpp
// and archived into the test binary by build.rs. All values are 64-bit so one
// declaration covers offsets, sizes, magic words and algorithm ids.
#[allow(dead_code)]
unsafe extern "C" {
    fn pqfw_c_image_magic() -> u64;
    fn pqfw_c_image_header_version() -> u64;
    fn pqfw_c_header_magic_offset() -> u64;
    fn pqfw_c_header_version_offset() -> u64;
    fn pqfw_c_header_svn_offset() -> u64;
    fn pqfw_c_header_sku_offset() -> u64;
    fn pqfw_c_header_image_size_offset() -> u64;
    fn pqfw_c_header_sig_algo_offset() -> u64;
    fn pqfw_c_header_hash_offset() -> u64;
    fn pqfw_c_header_crc_offset() -> u64;
    fn pqfw_c_header_signature_offset() -> u64;
    fn pqfw_c_signature_descriptor_magic() -> u64;
    fn pqfw_c_signature_descriptor_bytes() -> u64;
    fn pqfw_c_descriptor_magic_offset() -> u64;
    fn pqfw_c_descriptor_algorithm_offset() -> u64;
    fn pqfw_c_descriptor_signature_offset_offset() -> u64;
    fn pqfw_c_descriptor_signature_length_offset() -> u64;
    fn pqfw_c_descriptor_reserved_offset() -> u64;
    fn pqfw_c_signature_algorithm_ml_dsa_65() -> u64;
    fn pqfw_c_signature_algorithm_ml_dsa_87() -> u64;
    fn pqfw_c_signature_algorithm_lms() -> u64;
    fn pqfw_c_signature_algorithm_hss() -> u64;
    fn pqfw_c_sizeof_image_header() -> u64;
    fn pqfw_c_sizeof_signature_descriptor() -> u64;
    fn pqfw_c_hash_bytes() -> u64;
    fn pqfw_c_image_header_bytes() -> u64;
    fn pqfw_c_image_signature_bytes() -> u64;
}

#[cfg(test)]
mod tests {
    use super::*;

    const SHARED_ABI_VERSION: u32 = 1;

    /// Test-local error type: fallible helpers stay panic-free outside
    /// assertions.
    type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

    #[test]
    fn every_repository_reports_the_same_c_abi_version() {
        let versions = unsafe {
            [
                pqcore_abi_version(),
                pqverify_abi_version(),
                pqforge_hal_abi_version(),
                pqfoundry_abi_version(),
            ]
        };
        assert_eq!(
            versions, [SHARED_ABI_VERSION; 4],
            "PQCore, PQVerify, PQForge HAL and PQFoundry must agree on the C ABI version"
        );
    }

    #[test]
    fn protocol_constants_agree_with_the_shared_abi() {
        assert_eq!(pqcore_abi::ABI_VERSION, SHARED_ABI_VERSION);
        assert_eq!(
            u32::from(pqverify_core::frame::PROTOCOL_VERSION),
            SHARED_ABI_VERSION
        );
        assert_eq!(
            u32::from(pqfoundry_wire::frame::FRAME_VERSION),
            SHARED_ABI_VERSION
        );
    }

    #[test]
    fn public_headers_compile_together() {
        assert!(
            cfg!(conformance_headers_ok),
            "build.rs must compile the four public headers in one translation unit"
        );
    }

    // Every PQFirmware constant this crate mirrors, read once through the C ABI
    // exported by c/pqfw_image_header.cpp.
    #[derive(Clone, Copy)]
    struct FirmwareHeader {
        image_magic: u64,
        image_header_version: u64,
        magic_offset: u64,
        version_offset: u64,
        svn_offset: u64,
        sku_offset: u64,
        image_size_offset: u64,
        sig_algo_offset: u64,
        hash_offset: u64,
        crc_offset: u64,
        signature_offset: u64,
        descriptor_magic: u64,
        descriptor_bytes: u64,
        descriptor_magic_offset: u64,
        descriptor_algorithm_offset: u64,
        descriptor_signature_offset_offset: u64,
        descriptor_signature_length_offset: u64,
        descriptor_reserved_offset: u64,
        ml_dsa_65: u64,
        ml_dsa_87: u64,
        lms: u64,
        hss: u64,
        sizeof_image_header: u64,
        sizeof_descriptor: u64,
        hash_bytes: u64,
        image_header_bytes: u64,
        image_signature_bytes: u64,
    }

    fn firmware_header() -> FirmwareHeader {
        // SAFETY: every function is exported by c/pqfw_image_header.cpp and
        // returns a compile-time constant; none takes arguments or observes
        // memory.
        unsafe {
            FirmwareHeader {
                image_magic: pqfw_c_image_magic(),
                image_header_version: pqfw_c_image_header_version(),
                magic_offset: pqfw_c_header_magic_offset(),
                version_offset: pqfw_c_header_version_offset(),
                svn_offset: pqfw_c_header_svn_offset(),
                sku_offset: pqfw_c_header_sku_offset(),
                image_size_offset: pqfw_c_header_image_size_offset(),
                sig_algo_offset: pqfw_c_header_sig_algo_offset(),
                hash_offset: pqfw_c_header_hash_offset(),
                crc_offset: pqfw_c_header_crc_offset(),
                signature_offset: pqfw_c_header_signature_offset(),
                descriptor_magic: pqfw_c_signature_descriptor_magic(),
                descriptor_bytes: pqfw_c_signature_descriptor_bytes(),
                descriptor_magic_offset: pqfw_c_descriptor_magic_offset(),
                descriptor_algorithm_offset: pqfw_c_descriptor_algorithm_offset(),
                descriptor_signature_offset_offset: pqfw_c_descriptor_signature_offset_offset(),
                descriptor_signature_length_offset: pqfw_c_descriptor_signature_length_offset(),
                descriptor_reserved_offset: pqfw_c_descriptor_reserved_offset(),
                ml_dsa_65: pqfw_c_signature_algorithm_ml_dsa_65(),
                ml_dsa_87: pqfw_c_signature_algorithm_ml_dsa_87(),
                lms: pqfw_c_signature_algorithm_lms(),
                hss: pqfw_c_signature_algorithm_hss(),
                sizeof_image_header: pqfw_c_sizeof_image_header(),
                sizeof_descriptor: pqfw_c_sizeof_signature_descriptor(),
                hash_bytes: pqfw_c_hash_bytes(),
                image_header_bytes: pqfw_c_image_header_bytes(),
                image_signature_bytes: pqfw_c_image_signature_bytes(),
            }
        }
    }

    fn field_offset(base: u64, delta: u64) -> TestResult<u64> {
        base.checked_add(delta)
            .ok_or("field offset overflows u64".into())
    }

    fn put_u32(image: &mut [u8], offset: u64, value: u32) -> TestResult {
        let offset = usize::try_from(offset)?;
        let end = offset
            .checked_add(4)
            .ok_or("field offset overflows usize")?;
        let field = image
            .get_mut(offset..end)
            .ok_or_else(|| format!("field offset {offset:#x} is outside the image header"))?;
        field.copy_from_slice(&value.to_be_bytes());
        Ok(())
    }

    fn put_bytes(image: &mut [u8], offset: u64, value: &[u8]) -> TestResult {
        let offset = usize::try_from(offset)?;
        let end = offset
            .checked_add(value.len())
            .ok_or("field offset overflows usize")?;
        let field = image
            .get_mut(offset..end)
            .ok_or_else(|| format!("field offset {offset:#x} is outside the image header"))?;
        field.copy_from_slice(value);
        Ok(())
    }

    fn sha3_256_parts(parts: &[&[u8]]) -> TestResult<[u8; 32]> {
        let mut hasher = pqcore_hash::Sha3_256::new()?;
        for part in parts {
            hasher.update(part)?;
        }
        Ok(hasher.digest()?)
    }

    fn sha3_256(data: &[u8]) -> TestResult<[u8; 32]> {
        sha3_256_parts(&[data])
    }

    #[test]
    fn firmware_image_format_agrees_with_pqfoundry_image() -> TestResult {
        let fw = firmware_header();

        // Constants both sides name directly.
        assert_eq!(u64::from(pqfoundry_image::IMAGE_MAGIC), fw.image_magic);
        assert_eq!(
            u64::from(pqfoundry_image::HEADER_VERSION),
            fw.image_header_version
        );
        assert_eq!(pqfoundry_image::HEADER_BYTES as u64, fw.sizeof_image_header);
        assert_eq!(pqfoundry_image::HASH_BYTES as u64, fw.hash_bytes);
        assert_eq!(
            pqfoundry_image::SIGNATURE_BYTES as u64,
            fw.image_signature_bytes
        );
        assert_eq!(
            pqfoundry_image::SIGNATURE_DESCRIPTOR_BYTES as u64,
            fw.descriptor_bytes
        );
        assert_eq!(
            u64::from(pqfoundry_image::SIGNATURE_DESCRIPTOR_MAGIC),
            fw.descriptor_magic
        );
        assert_eq!(fw.sizeof_descriptor, fw.descriptor_bytes);
        assert_eq!(fw.image_header_bytes, fw.sizeof_image_header);
        assert!(
            fw.signature_offset
                .checked_add(fw.descriptor_bytes)
                .is_some_and(|end| end <= fw.sizeof_image_header),
            "signature descriptor must fit the signature field"
        );

        // Algorithm ids: one Rust enum variant against one C++ enumerator.
        for (algorithm, cpp_id) in [
            (pqfoundry_image::SignatureAlgorithm::MlDsa65, fw.ml_dsa_65),
            (pqfoundry_image::SignatureAlgorithm::MlDsa87, fw.ml_dsa_87),
            (pqfoundry_image::SignatureAlgorithm::Lms, fw.lms),
            (pqfoundry_image::SignatureAlgorithm::Hss, fw.hss),
        ] {
            let cpp_id = u32::try_from(cpp_id)?;
            assert_eq!(algorithm.id(), cpp_id);
            assert_eq!(
                pqfoundry_image::SignatureAlgorithm::from_id(cpp_id),
                Some(algorithm)
            );
        }

        // Build a valid image by writing every field at the offset PQFirmware
        // reports. If pqfoundry-image reads a different offset, `parse`
        // returns different values and the assertions below fail.
        let payload: &[u8] = b"conformance pqfw payload";
        let payload_len = u32::try_from(payload.len())?;
        let sku_mask = 0b101;
        let expected_sku = 0b001;
        let svn = 7;
        let max_image_size = 4096;

        let mut header = [0_u8; pqfoundry_image::HEADER_BYTES];
        put_u32(&mut header, fw.magic_offset, u32::try_from(fw.image_magic)?)?;
        put_u32(
            &mut header,
            fw.version_offset,
            u32::try_from(fw.image_header_version)?,
        )?;
        put_u32(&mut header, fw.svn_offset, svn)?;
        put_u32(&mut header, fw.sku_offset, sku_mask)?;
        put_u32(&mut header, fw.image_size_offset, payload_len)?;
        put_u32(
            &mut header,
            fw.sig_algo_offset,
            u32::try_from(fw.ml_dsa_65)?,
        )?;
        let payload_hash = sha3_256(payload)?;
        put_bytes(&mut header, fw.hash_offset, &payload_hash)?;
        let crc_prefix = header
            .get(..usize::try_from(fw.crc_offset)?)
            .ok_or("CRC offset is outside the image header")?;
        let crc = pqfoundry_wire::crc32c::crc32c(crc_prefix);
        put_u32(&mut header, fw.crc_offset, crc)?;

        let parsed = pqfoundry_image::ImageHeader::parse(&header)?;
        assert_eq!(parsed.version(), u32::try_from(fw.image_header_version)?);
        assert_eq!(parsed.svn(), svn);
        assert_eq!(parsed.sku_mask(), sku_mask);
        assert_eq!(parsed.image_size(), payload_len);
        assert_eq!(parsed.algorithm().id(), u32::try_from(fw.ml_dsa_65)?);
        assert_eq!(parsed.image_hash(), &payload_hash);
        assert_eq!(parsed.header_crc32c(), crc);
        parsed.validate(&header, expected_sku, max_image_size)?;

        let mut image = Vec::from(header);
        image.extend_from_slice(payload);
        let verified = pqfoundry_image::verify_image(&image, expected_sku, svn, max_image_size)?;
        assert_eq!(verified.svn(), svn);
        assert_eq!(verified.image_size(), payload_len);
        assert_eq!(verified.algorithm().id(), u32::try_from(fw.ml_dsa_65)?);

        // The SIG1 descriptor lives in the signature field. Writing it at the
        // offsets PQFirmware reports and verifying the detached image checks
        // the descriptor magic, its field offsets and the signed-bytes
        // arithmetic on both sides.
        let signature: &[u8] = b"detached conformance signature";
        let signed_bytes = u32::try_from(image.len())?;
        let signature_len = u32::try_from(signature.len())?;
        let mut detached_header = header;
        put_u32(
            &mut detached_header,
            field_offset(fw.signature_offset, fw.descriptor_magic_offset)?,
            u32::try_from(fw.descriptor_magic)?,
        )?;
        put_u32(
            &mut detached_header,
            field_offset(fw.signature_offset, fw.descriptor_algorithm_offset)?,
            u32::try_from(fw.ml_dsa_65)?,
        )?;
        put_u32(
            &mut detached_header,
            field_offset(fw.signature_offset, fw.descriptor_signature_offset_offset)?,
            signed_bytes,
        )?;
        put_u32(
            &mut detached_header,
            field_offset(fw.signature_offset, fw.descriptor_signature_length_offset)?,
            signature_len,
        )?;
        put_u32(
            &mut detached_header,
            field_offset(fw.signature_offset, fw.descriptor_reserved_offset)?,
            0,
        )?;
        let mut detached = Vec::from(detached_header);
        detached.extend_from_slice(payload);
        detached.extend_from_slice(signature);
        let verified = pqfoundry_image::verify_image(&detached, expected_sku, 0, max_image_size)?;
        assert_eq!(verified.svn(), svn);
        Ok(())
    }

    /// Transcript domain tag, including its terminating zero byte.
    const TRANSCRIPT_DOMAIN_TAG: &[u8] = b"PQVERIFY/TRANSCRIPT/V1\0";
    const FRAME_HEADER_BYTES: usize = 12;
    const FRAME_PROTOCOL_VERSION: u8 = 1;

    /// Rebuilds pqverify's canonical 12-byte frame header from its documented
    /// layout (pqverify-core/src/frame.rs) instead of calling pqverify, so the
    /// two digest implementations stay independent:
    ///
    /// | Offset | Size | Field |
    /// | --- | --- | --- |
    /// | 0 | 1 | protocol version (`1`) |
    /// | 1 | 1 | reserved (`0`) |
    /// | 2 | 2 | stage identifier (BE) |
    /// | 4 | 4 | sequence number (BE) |
    /// | 8 | 2 | payload length (BE) |
    /// | 10 | 2 | reserved (`0`) |
    fn manual_frame_header(
        stage: u16,
        sequence: u32,
        payload_len: u16,
    ) -> [u8; FRAME_HEADER_BYTES] {
        let [stage_hi, stage_lo] = stage.to_be_bytes();
        let [seq_0, seq_1, seq_2, seq_3] = sequence.to_be_bytes();
        let [len_hi, len_lo] = payload_len.to_be_bytes();
        [
            FRAME_PROTOCOL_VERSION,
            0,
            stage_hi,
            stage_lo,
            seq_0,
            seq_1,
            seq_2,
            seq_3,
            len_hi,
            len_lo,
            0,
            0,
        ]
    }

    #[test]
    fn transcript_digest_agrees_with_a_manual_pqcore_hash_chain() -> TestResult {
        // Construction, documented in pqverify-core/src/transcript.rs:
        //
        //   chain_0 = SHA3-256(DOMAIN_TAG || 0^32)
        //   chain_n = SHA3-256(DOMAIN_TAG || chain_{n-1}
        //                      || canonical_frame_header || payload)
        //
        // The chain is recomputed here with pqcore-hash only, so a change to
        // the domain tag, the frame encoding or the chaining in either
        // repository breaks this test.
        let empty = sha3_256_parts(&[TRANSCRIPT_DOMAIN_TAG, &[0_u8; 32]])?;
        let mut transcript = pqverify_core::Transcript::new();
        assert_eq!(transcript.digest().into_bytes(), empty);
        assert_eq!(transcript.frame_count(), 0);

        let frames: [(u16, u32, &[u8]); 2] = [(0x0102, 0x0304_0506, b"abc"), (7, 8, b"")];
        let mut chain = empty;
        for (stage, sequence, payload) in frames {
            let payload_len = u16::try_from(payload.len())?;
            let header = manual_frame_header(stage, sequence, payload_len);
            let expected = sha3_256_parts(&[TRANSCRIPT_DOMAIN_TAG, &chain, &header, payload])?;
            let observed = transcript.append(stage, sequence, payload)?.into_bytes();
            assert_eq!(
                observed, expected,
                "pqverify and pqcore-hash disagree on frame ({stage}, {sequence})"
            );
            chain = expected;
        }
        assert_eq!(transcript.frame_count(), 2);
        assert_eq!(transcript.digest().into_bytes(), chain);
        Ok(())
    }

    #[test]
    fn accelerator_capabilities_agree_with_the_shared_abi() -> TestResult {
        use pqforge_hal_core::accelerator::{
            Capabilities, FAMILY_ALL, FAMILY_ML_DSA, FAMILY_ML_KEM, FAMILY_SLH_DSA,
        };

        let family_mask = FAMILY_ML_KEM | FAMILY_ML_DSA | FAMILY_SLH_DSA;
        assert_eq!(family_mask & !FAMILY_ALL, 0);

        let capabilities = Capabilities::new(
            u16::try_from(pqcore_abi::ABI_VERSION)?,
            family_mask,
            4096,
            4096,
            4,
        )?;
        assert_eq!(
            u32::from(capabilities.abi_version()),
            pqcore_abi::ABI_VERSION,
            "pqforge_hal capabilities must report the shared pqcore-abi version"
        );
        assert_eq!(capabilities.family_mask() & FAMILY_ML_KEM, FAMILY_ML_KEM);
        assert_eq!(capabilities.family_mask() & FAMILY_ML_DSA, FAMILY_ML_DSA);
        assert_eq!(capabilities.family_mask() & FAMILY_SLH_DSA, FAMILY_SLH_DSA);
        assert_eq!(capabilities.reserved(), 0);

        // The C mirror of the same value must carry identical fields.
        let mirrored = pqforge_hal_ffi::PqforgeCapabilities::from_capabilities(&capabilities);
        assert_eq!(u32::from(mirrored.abi_version), pqcore_abi::ABI_VERSION);
        assert_eq!(mirrored.family_mask, family_mask);
        assert_eq!(mirrored.max_input_bytes, capabilities.max_input_bytes());
        assert_eq!(mirrored.max_output_bytes, capabilities.max_output_bytes());
        assert_eq!(mirrored.ring_depth, capabilities.ring_depth());
        assert_eq!(mirrored.reserved, capabilities.reserved());
        Ok(())
    }
}
