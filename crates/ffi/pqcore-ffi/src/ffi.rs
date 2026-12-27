//! C ABI entry points.
//!
//! Pointer-taking functions are `unsafe extern "C"` and document their
//! contracts. Each `unsafe` block performs exactly one operation.

use core::slice;

use pqcore_module::Module;
use pqcore_module::integrity::SliceIntegrityRegion;
use pqcore_types::{Entropy, EntropyDeclaration, EntropySourceClass, Result};

use crate::entropy::CallbackEntropy;
use crate::error::{DETAIL_NULL_POINTER, PqcoreError};
use crate::handle::{self, with_entry};
use crate::integrity::SectionIntegrityRegion;
use crate::types::PqcoreEntropyCallbackDescriptor;
use crate::types::{
    PQCORE_ABI_VERSION, PQCORE_ENTROPY_CLASS_HARDWARE_TRNG, PQCORE_ENTROPY_CLASS_HYBRID,
    PQCORE_ENTROPY_CLASS_OS_CSPRNG, PQCORE_ENTROPY_CLASS_QRNG, PQCORE_ENTROPY_CLASS_TEST_MOCK,
    PqcoreBuffer, PqcoreConstBuffer, PqcoreModule, PqcoreServiceOutput,
};

const DETAIL_BUFFER_LENGTH: u32 = 0x1301;
const DETAIL_BUFFER_RESERVED: u32 = 0x1302;
const DETAIL_ENTROPY_CLASS: u32 = 0x1303;

fn to_c(result: Result<()>) -> PqcoreError {
    match result {
        Ok(()) => PqcoreError::OK,
        Err(error) => PqcoreError::from_error(error),
    }
}

/// # Safety
///
/// `out` must be valid for writing one `T`.
pub(crate) unsafe fn write_result<T>(result: Result<T>, out: *mut T) -> PqcoreError {
    match result {
        Ok(value) => {
            // SAFETY: the caller guarantees `out` is valid for one write.
            unsafe { out.write(value) };
            PqcoreError::OK
        }
        Err(error) => PqcoreError::from_error(error),
    }
}

/// # Safety
///
/// `out` must be valid for `source.len()` writes.
unsafe fn write_bytes(out: *mut u8, source: &[u8]) -> PqcoreError {
    // SAFETY: the caller guarantees the destination length and validity.
    let target = unsafe { slice::from_raw_parts_mut(out, source.len()) };
    target.copy_from_slice(source);
    PqcoreError::OK
}

/// # Safety
///
/// `pointer` must be valid for `length` reads when non-zero.
pub(crate) unsafe fn input<'a>(pointer: *const u8, length: usize) -> Result<&'a [u8]> {
    if length == 0 {
        return Ok(&[]);
    }
    if pointer.is_null() {
        return Err(pqcore_types::Error::invalid_argument(DETAIL_NULL_POINTER));
    }
    // SAFETY: the caller guarantees `pointer` is valid for `length` reads.
    Ok(unsafe { slice::from_raw_parts(pointer, length) })
}

/// # Safety
///
/// `pointer` must be valid for `length` writes and `length` must be non-zero.
pub(crate) unsafe fn output<'a>(pointer: *mut u8, length: usize) -> Result<&'a mut [u8]> {
    if length == 0 {
        return Err(pqcore_types::Error::invalid_length(DETAIL_NULL_POINTER));
    }
    if pointer.is_null() {
        return Err(pqcore_types::Error::invalid_argument(DETAIL_NULL_POINTER));
    }
    // SAFETY: the caller guarantees `pointer` is valid for `length` writes.
    Ok(unsafe { slice::from_raw_parts_mut(pointer, length) })
}

fn descriptor_length(len: u32) -> Result<usize> {
    usize::try_from(len).map_err(|_| pqcore_types::Error::invalid_length(DETAIL_BUFFER_LENGTH))
}

/// Borrows a caller-owned input descriptor of exactly `expected` bytes.
///
/// # Safety
///
/// `buffer.data` must be valid for `buffer.len` reads when non-zero, and the
/// returned slice must not outlive the caller's buffer.
pub(crate) unsafe fn input_buffer<'a>(
    buffer: PqcoreConstBuffer,
    expected: usize,
) -> Result<&'a [u8]> {
    if buffer.reserved != 0 {
        return Err(pqcore_types::Error::invalid_argument(
            DETAIL_BUFFER_RESERVED,
        ));
    }
    let length = descriptor_length(buffer.len)?;
    if length != expected {
        return Err(pqcore_types::Error::invalid_length(DETAIL_BUFFER_LENGTH));
    }
    // SAFETY: forwarded from the caller; `input` checks null and length zero.
    unsafe { input(buffer.data, length) }
}

/// Borrows a caller-owned input descriptor of any length.
///
/// # Safety
///
/// Same as [`input_buffer`].
pub(crate) unsafe fn input_buffer_any<'a>(buffer: PqcoreConstBuffer) -> Result<&'a [u8]> {
    if buffer.reserved != 0 {
        return Err(pqcore_types::Error::invalid_argument(
            DETAIL_BUFFER_RESERVED,
        ));
    }
    let length = descriptor_length(buffer.len)?;
    // SAFETY: forwarded from the caller.
    unsafe { input(buffer.data, length) }
}

/// Borrows a caller-owned output descriptor of exactly `expected` bytes.
///
/// # Safety
///
/// `buffer.data` must be valid for `buffer.len` writes and must not alias any
/// other live buffer for the duration of the returned slice.
pub(crate) unsafe fn output_buffer<'a>(
    buffer: PqcoreBuffer,
    expected: usize,
) -> Result<&'a mut [u8]> {
    if buffer.reserved != 0 {
        return Err(pqcore_types::Error::invalid_argument(
            DETAIL_BUFFER_RESERVED,
        ));
    }
    let length = descriptor_length(buffer.len)?;
    if length != expected {
        return Err(pqcore_types::Error::invalid_length(DETAIL_BUFFER_LENGTH));
    }
    // SAFETY: forwarded from the caller; `output` rejects null and zero length.
    unsafe { output(buffer.data, length) }
}

struct SliceEntropy<'a> {
    bytes: &'a [u8],
    position: usize,
}

impl Entropy for SliceEntropy<'_> {
    fn fill(&mut self, out: &mut [u8]) -> Result<()> {
        let remaining = self.bytes.len().saturating_sub(self.position);
        if out.len() > remaining {
            return Err(pqcore_types::Error::entropy_failure(1));
        }
        let end = self.position.wrapping_add(out.len());
        let source = self
            .bytes
            .get(self.position..end)
            .ok_or(pqcore_types::Error::entropy_failure(2))?;
        out.copy_from_slice(source);
        self.position = end;
        Ok(())
    }
}

/// Returns the ABI version implemented by this library.
#[unsafe(no_mangle)]
pub extern "C" fn pqcore_abi_version() -> u32 {
    PQCORE_ABI_VERSION
}

/// Returns the operating-system process identity.
#[cfg(not(target_family = "wasm"))]
fn process_id() -> u64 {
    u64::from(std::process::id())
}

/// Returns the process identity used by the DRBG probe on WebAssembly.
///
/// WebAssembly has no OS process identity or `fork`, and the standard
/// library's `process::id()` panics on `wasm32-unknown-unknown`. The probe
/// therefore returns a constant identity, so the process-change check never
/// triggers.
#[cfg(target_family = "wasm")]
fn process_id() -> u64 {
    1
}

/// Creates a module with the platform process probe installed.
fn create_module() -> Result<PqcoreModule> {
    let mut module = Module::new();
    module.set_process_probe(process_id);
    handle::create(module)
}

/// Creates a module and writes its handle.
///
/// # Safety
///
/// `out` must be non-null, aligned, and valid for writing one `pqcore_module_t`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pqcore_module_create(out: *mut PqcoreModule) -> PqcoreError {
    if out.is_null() {
        return PqcoreError::invalid_argument(DETAIL_NULL_POINTER);
    }
    // SAFETY: `out` is non-null and valid for one write per the C contract.
    unsafe { write_result(create_module(), out) }
}

/// Destroys a module handle.
#[unsafe(no_mangle)]
pub extern "C" fn pqcore_module_destroy(handle: PqcoreModule) -> PqcoreError {
    to_c(handle::destroy(handle))
}

/// Reads the lifecycle state.
///
/// # Safety
///
/// `out` must be non-null and valid for writing one `uint8_t`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pqcore_module_state(handle: PqcoreModule, out: *mut u8) -> PqcoreError {
    if out.is_null() {
        return PqcoreError::invalid_argument(DETAIL_NULL_POINTER);
    }
    // SAFETY: `out` is non-null and valid for one write per the C contract.
    unsafe { write_result(with_entry(handle, |module| Ok(module.state().raw())), out) }
}

/// Runs the integrity check over a caller-provided image.
///
/// # Safety
///
/// `image` must be valid for `image_len` reads, and `expected_digest` must be
/// valid for 32 reads.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pqcore_module_integrity_check(
    handle: PqcoreModule,
    image: *const u8,
    image_len: u32,
    expected_digest: *const u8,
) -> PqcoreError {
    if expected_digest.is_null() {
        return PqcoreError::invalid_argument(DETAIL_NULL_POINTER);
    }
    let length = match usize::try_from(image_len) {
        Ok(length) => length,
        Err(_) => return PqcoreError::invalid_argument(DETAIL_NULL_POINTER),
    };
    // SAFETY: the caller guarantees `image` validity; the helper checks null.
    let image = match unsafe { input(image, length) } {
        Ok(image) => image,
        Err(error) => return PqcoreError::from_error(error),
    };
    // SAFETY: `expected_digest` is non-null and valid for 32 reads per the
    // caller contract; `[u8; 32]` has alignment one.
    let expected: &[u8; 32] = unsafe { &*expected_digest.cast::<[u8; 32]>() };
    let mut region = SliceIntegrityRegion::new(image, expected);
    to_c(with_entry(handle, |module| {
        module.integrity_check(&mut region)
    }))
}

/// Runs the integrity check over the module's own image.
///
/// The expected digest is embedded at build time, so the caller cannot supply
/// it. Fails closed when the build did not provision a digest.
#[unsafe(no_mangle)]
pub extern "C" fn pqcore_module_integrity_check_embedded(handle: PqcoreModule) -> PqcoreError {
    let mut region = match SectionIntegrityRegion::own_image() {
        Ok(region) => region,
        Err(error) => return PqcoreError::from_error(error),
    };
    to_c(with_entry(handle, |module| {
        module.integrity_check(&mut region)
    }))
}

/// Runs the algorithm self-tests.
#[unsafe(no_mangle)]
pub extern "C" fn pqcore_module_self_test(handle: PqcoreModule) -> PqcoreError {
    to_c(with_entry(handle, |module| module.run_self_tests()))
}

/// Instantiates the DRBG from caller-provided seed material.
///
/// The caller is responsible for supplying entropy from an approved source;
/// this entry point does not assess entropy.
///
/// # Safety
///
/// `seed_material` must be valid for `seed_len` reads and `seed_len` must be
/// at least 48 (32 entropy bytes followed by a 16-byte nonce).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pqcore_module_instantiate_drbg(
    handle: PqcoreModule,
    seed_material: *const u8,
    seed_len: u32,
) -> PqcoreError {
    let length = match usize::try_from(seed_len) {
        Ok(length) => length,
        Err(_) => return PqcoreError::invalid_argument(DETAIL_NULL_POINTER),
    };
    if length < 48 {
        return PqcoreError::invalid_argument(DETAIL_NULL_POINTER);
    }
    // SAFETY: the caller guarantees `seed_material` validity for `length`.
    let material = match unsafe { input(seed_material, length) } {
        Ok(material) => material,
        Err(error) => return PqcoreError::from_error(error),
    };
    let mut entropy = SliceEntropy {
        bytes: material,
        position: 0,
    };
    to_c(with_entry(handle, |module| {
        module.instantiate_drbg(&mut entropy)
    }))
}

/// Completes module initialization.
#[unsafe(no_mangle)]
pub extern "C" fn pqcore_module_finalize(handle: PqcoreModule) -> PqcoreError {
    to_c(with_entry(handle, |module| module.finalize()))
}

/// Declares the entropy source used to seed the module DRBG.
///
/// The declaration is an integrator attestation, not an assessment by the
/// module. Key generation refuses to run without a sufficient declaration.
#[unsafe(no_mangle)]
pub extern "C" fn pqcore_module_declare_entropy_source(
    handle: PqcoreModule,
    source_class: u8,
    assessed_min_entropy_bits: u16,
) -> PqcoreError {
    let class = match source_class {
        PQCORE_ENTROPY_CLASS_OS_CSPRNG => EntropySourceClass::OsCsprng,
        PQCORE_ENTROPY_CLASS_HARDWARE_TRNG => EntropySourceClass::HardwareTrng,
        PQCORE_ENTROPY_CLASS_QRNG => EntropySourceClass::Qrng,
        PQCORE_ENTROPY_CLASS_HYBRID => EntropySourceClass::Hybrid,
        PQCORE_ENTROPY_CLASS_TEST_MOCK => EntropySourceClass::TestMock,
        _ => return PqcoreError::invalid_argument(DETAIL_ENTROPY_CLASS),
    };
    let declaration = match EntropyDeclaration::new(class, assessed_min_entropy_bits) {
        Ok(declaration) => declaration,
        Err(error) => return PqcoreError::from_error(error),
    };
    to_c(with_entry(handle, |module| {
        module.declare_entropy_source(declaration)
    }))
}

/// Computes SHA-256 over `input_data`.
///
/// # Safety
///
/// `input_data` must be valid for `input_len` reads, `digest_out` must be valid
/// for 32 writes, and `service_out` must be valid for one write.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pqcore_module_sha256(
    handle: PqcoreModule,
    input_data: *const u8,
    input_len: u32,
    digest_out: *mut u8,
    service_out: *mut PqcoreServiceOutput,
) -> PqcoreError {
    if digest_out.is_null() || service_out.is_null() {
        return PqcoreError::invalid_argument(DETAIL_NULL_POINTER);
    }
    let length = match usize::try_from(input_len) {
        Ok(length) => length,
        Err(_) => return PqcoreError::invalid_argument(DETAIL_NULL_POINTER),
    };
    // SAFETY: the caller guarantees `input_data` validity; the helper checks null.
    let input = match unsafe { input(input_data, length) } {
        Ok(input) => input,
        Err(error) => return PqcoreError::from_error(error),
    };
    let result = with_entry(handle, |module| {
        let mut operational = module.operational()?;
        let mut digest = [0_u8; 32];
        let service = operational.sha256(input, &mut digest)?;
        Ok((PqcoreServiceOutput::from_service(service), digest))
    });
    match result {
        Ok((service, digest)) => {
            // SAFETY: `digest_out` is non-null and valid for 32 writes.
            let written = unsafe { write_bytes(digest_out, &digest) };
            if !written.is_ok() {
                return written;
            }
            // SAFETY: `service_out` is non-null and valid for one write.
            unsafe { write_result(Ok(service), service_out) }
        }
        Err(error) => PqcoreError::from_error(error),
    }
}

/// Computes SHA3-256 over `input_data`.
///
/// # Safety
///
/// `input_data` must be valid for `input_len` reads, `digest_out` must be valid
/// for 32 writes, and `service_out` must be valid for one write.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pqcore_module_sha3_256(
    handle: PqcoreModule,
    input_data: *const u8,
    input_len: u32,
    digest_out: *mut u8,
    service_out: *mut PqcoreServiceOutput,
) -> PqcoreError {
    if digest_out.is_null() || service_out.is_null() {
        return PqcoreError::invalid_argument(DETAIL_NULL_POINTER);
    }
    let length = match usize::try_from(input_len) {
        Ok(length) => length,
        Err(_) => return PqcoreError::invalid_argument(DETAIL_NULL_POINTER),
    };
    // SAFETY: the caller guarantees `input_data` validity; the helper checks null.
    let input = match unsafe { input(input_data, length) } {
        Ok(input) => input,
        Err(error) => return PqcoreError::from_error(error),
    };
    let result = with_entry(handle, |module| {
        let mut operational = module.operational()?;
        let mut digest = [0_u8; 32];
        let service = operational.sha3_256(input, &mut digest)?;
        Ok((PqcoreServiceOutput::from_service(service), digest))
    });
    match result {
        Ok((service, digest)) => {
            // SAFETY: `digest_out` is non-null and valid for 32 writes.
            let written = unsafe { write_bytes(digest_out, &digest) };
            if !written.is_ok() {
                return written;
            }
            // SAFETY: `service_out` is non-null and valid for one write.
            unsafe { write_result(Ok(service), service_out) }
        }
        Err(error) => PqcoreError::from_error(error),
    }
}

/// Squeezes SHAKE128 output.
///
/// # Safety
///
/// `input_data` must be valid for `input_len` reads, `output` must be valid
/// for `output_len` writes, and `service_out` must be valid for one write.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pqcore_module_shake128(
    handle: PqcoreModule,
    input_data: *const u8,
    input_len: u32,
    output_data: *mut u8,
    output_len: u32,
    service_out: *mut PqcoreServiceOutput,
) -> PqcoreError {
    if output_data.is_null() || service_out.is_null() {
        return PqcoreError::invalid_argument(DETAIL_NULL_POINTER);
    }
    let in_len = match usize::try_from(input_len) {
        Ok(length) => length,
        Err(_) => return PqcoreError::invalid_argument(DETAIL_NULL_POINTER),
    };
    let out_len = match usize::try_from(output_len) {
        Ok(length) => length,
        Err(_) => return PqcoreError::invalid_argument(DETAIL_NULL_POINTER),
    };
    // SAFETY: caller guarantees `input_data` validity; helper checks null/len.
    let input = match unsafe { input(input_data, in_len) } {
        Ok(input) => input,
        Err(error) => return PqcoreError::from_error(error),
    };
    // SAFETY: caller guarantees `output` validity for `out_len` writes.
    let out = match unsafe { output(output_data, out_len) } {
        Ok(out) => out,
        Err(error) => return PqcoreError::from_error(error),
    };
    let result = with_entry(handle, |module| {
        let mut operational = module.operational()?;
        let service = operational.shake128(input, out)?;
        Ok(PqcoreServiceOutput::from_service(service))
    });
    match result {
        Ok(service) => {
            // SAFETY: `service_out` is non-null and valid for one write.
            unsafe { write_result(Ok(service), service_out) }
        }
        Err(error) => {
            pqcore_secret::zeroize_volatile(out);
            PqcoreError::from_error(error)
        }
    }
}

/// Squeezes SHAKE256 output.
///
/// # Safety
///
/// `input_data` must be valid for `input_len` reads, `output` must be valid
/// for `output_len` writes, and `service_out` must be valid for one write.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pqcore_module_shake256(
    handle: PqcoreModule,
    input_data: *const u8,
    input_len: u32,
    output_data: *mut u8,
    output_len: u32,
    service_out: *mut PqcoreServiceOutput,
) -> PqcoreError {
    if output_data.is_null() || service_out.is_null() {
        return PqcoreError::invalid_argument(DETAIL_NULL_POINTER);
    }
    let in_len = match usize::try_from(input_len) {
        Ok(length) => length,
        Err(_) => return PqcoreError::invalid_argument(DETAIL_NULL_POINTER),
    };
    let out_len = match usize::try_from(output_len) {
        Ok(length) => length,
        Err(_) => return PqcoreError::invalid_argument(DETAIL_NULL_POINTER),
    };
    // SAFETY: caller guarantees `input_data` validity; helper checks null/len.
    let input = match unsafe { input(input_data, in_len) } {
        Ok(input) => input,
        Err(error) => return PqcoreError::from_error(error),
    };
    // SAFETY: caller guarantees `output` validity for `out_len` writes.
    let out = match unsafe { output(output_data, out_len) } {
        Ok(out) => out,
        Err(error) => return PqcoreError::from_error(error),
    };
    let result = with_entry(handle, |module| {
        let mut operational = module.operational()?;
        let service = operational.shake256(input, out)?;
        Ok(PqcoreServiceOutput::from_service(service))
    });
    match result {
        Ok(service) => {
            // SAFETY: `service_out` is non-null and valid for one write.
            unsafe { write_result(Ok(service), service_out) }
        }
        Err(error) => {
            pqcore_secret::zeroize_volatile(out);
            PqcoreError::from_error(error)
        }
    }
}

/// Applies Keccak-f\[1600\] to one or more 25-word states in place.
///
/// `state_count` must be 1, 2, or 4. Each state is 25 little-endian `u64`
/// lanes (200 bytes).
///
/// # Safety
///
/// `states` must point to `state_count * 25` contiguous `u64` values, be
/// 8-byte aligned, valid for reads and writes for the duration of the call,
/// and `service_out` must be valid for one write.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pqcore_module_keccak_permute(
    handle: PqcoreModule,
    states: *mut u64,
    state_count: u32,
    service_out: *mut PqcoreServiceOutput,
) -> PqcoreError {
    if service_out.is_null() {
        return PqcoreError::invalid_argument(DETAIL_NULL_POINTER);
    }
    let count = match state_count {
        1 => 1_usize,
        2 => 2_usize,
        4 => 4_usize,
        _ => return PqcoreError::invalid_argument(DETAIL_BUFFER_LENGTH),
    };
    if states.is_null() {
        return PqcoreError::invalid_argument(DETAIL_NULL_POINTER);
    }
    if states.align_offset(core::mem::align_of::<u64>()) != 0 {
        return PqcoreError::invalid_argument(DETAIL_NULL_POINTER);
    }
    let words = match count.checked_mul(25) {
        Some(words) => words,
        None => return PqcoreError::invalid_argument(DETAIL_BUFFER_LENGTH),
    };
    // SAFETY: caller guarantees `states` points to `count*25` u64 values.
    let slice = unsafe { core::slice::from_raw_parts_mut(states, words) };
    let result = with_entry(handle, |module| {
        let mut operational = module.operational()?;
        let mut arrays: [[u64; 25]; 4] = [[0_u64; 25]; 4];
        let (chunks, _rem) = slice.as_chunks::<25>();
        for (idx, chunk) in chunks.iter().take(count).enumerate() {
            if let Some(dst) = arrays.get_mut(idx) {
                *dst = *chunk;
            }
        }
        let active = arrays
            .get_mut(..count)
            .ok_or(pqcore_types::Error::invalid_length(DETAIL_BUFFER_LENGTH))?;
        let service = operational.keccak_f1600_permute(active)?;
        let (chunks_mut, _rem) = slice.as_chunks_mut::<25>();
        for (idx, chunk) in chunks_mut.iter_mut().take(count).enumerate() {
            if let Some(src) = arrays.get(idx) {
                *chunk = *src;
            }
        }
        Ok(PqcoreServiceOutput::from_service(service))
    });
    match result {
        Ok(service) => {
            // SAFETY: `service_out` is non-null and valid for one write.
            unsafe { write_result(Ok(service), service_out) }
        }
        Err(error) => PqcoreError::from_error(error),
    }
}

/// Installs an entropy callback and instantiates the module DRBG from it.
///
/// # Safety
///
/// `descriptor` must be valid for one read and its callback must follow the
/// pqcore-abi entropy contract for the lifetime of this call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pqcore_module_set_entropy_callback(
    handle: PqcoreModule,
    descriptor: *const PqcoreEntropyCallbackDescriptor,
) -> PqcoreError {
    if descriptor.is_null() {
        return PqcoreError::invalid_argument(DETAIL_NULL_POINTER);
    }
    // SAFETY: caller guarantees descriptor is valid for one read.
    let descriptor = unsafe { *descriptor };
    let abi_descriptor = pqcore_abi::EntropyCallbackDescriptor {
        context: descriptor.context,
        fill: descriptor.fill,
    };
    // SAFETY: caller guarantees callback follows the contract.
    let mut source = match unsafe { CallbackEntropy::new(abi_descriptor) } {
        Ok(source) => source,
        Err(error) => return PqcoreError::from_error(error),
    };
    to_c(with_entry(handle, |module| {
        module.instantiate_drbg(&mut source)
    }))
}

/// Generates random bytes from the module DRBG.
///
/// # Safety
///
/// `out` must be valid for `out_len` writes and `service_out` must be valid for
/// one write.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pqcore_module_random_bytes(
    handle: PqcoreModule,
    out: *mut u8,
    out_len: u32,
    service_out: *mut PqcoreServiceOutput,
) -> PqcoreError {
    if service_out.is_null() {
        return PqcoreError::invalid_argument(DETAIL_NULL_POINTER);
    }
    let length = match usize::try_from(out_len) {
        Ok(length) => length,
        Err(_) => return PqcoreError::invalid_argument(DETAIL_NULL_POINTER),
    };
    // SAFETY: the caller guarantees `out` validity for `length` writes.
    let buffer = match unsafe { output(out, length) } {
        Ok(buffer) => buffer,
        Err(error) => return PqcoreError::from_error(error),
    };
    match with_entry(handle, |module| {
        let mut operational = module.operational()?;
        operational.random_bytes(buffer)
    }) {
        Ok(service) => {
            // SAFETY: `service_out` is non-null and valid for one write.
            unsafe { write_result(Ok(PqcoreServiceOutput::from_service(service)), service_out) }
        }
        Err(error) => PqcoreError::from_error(error),
    }
}

/// Reseeds (or re-instantiates) the module DRBG.
///
/// # Safety
///
/// `seed_material` must be valid for `seed_len` reads, `seed_len` must be at
/// least 32, and `service_out` must be valid for one write.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pqcore_module_reseed(
    handle: PqcoreModule,
    seed_material: *const u8,
    seed_len: u32,
    service_out: *mut PqcoreServiceOutput,
) -> PqcoreError {
    if service_out.is_null() {
        return PqcoreError::invalid_argument(DETAIL_NULL_POINTER);
    }
    let length = match usize::try_from(seed_len) {
        Ok(length) => length,
        Err(_) => return PqcoreError::invalid_argument(DETAIL_NULL_POINTER),
    };
    if length < 32 {
        return PqcoreError::invalid_argument(DETAIL_NULL_POINTER);
    }
    // SAFETY: the caller guarantees `seed_material` validity for `length`.
    let material = match unsafe { input(seed_material, length) } {
        Ok(material) => material,
        Err(error) => return PqcoreError::from_error(error),
    };
    let mut entropy = SliceEntropy {
        bytes: material,
        position: 0,
    };
    match with_entry(handle, |module| {
        let mut operational = module.operational()?;
        operational.reseed(&mut entropy)
    }) {
        Ok(service) => {
            // SAFETY: `service_out` is non-null and valid for one write.
            unsafe { write_result(Ok(PqcoreServiceOutput::from_service(service)), service_out) }
        }
        Err(error) => PqcoreError::from_error(error),
    }
}

/// Zeroizes DRBG state; it can be re-instantiated by `reseed`.
#[unsafe(no_mangle)]
pub extern "C" fn pqcore_module_zeroize(handle: PqcoreModule) -> PqcoreError {
    to_c(with_entry(handle, |module| {
        module.zeroize();
        Ok(())
    }))
}

/// Reads the latched module error, or `PQCORE_OK`.
///
/// # Safety
///
/// `out` must be non-null and valid for writing one `pqcore_error_t`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pqcore_module_last_error(
    handle: PqcoreModule,
    out: *mut PqcoreError,
) -> PqcoreError {
    if out.is_null() {
        return PqcoreError::invalid_argument(DETAIL_NULL_POINTER);
    }
    let result = with_entry(handle, |module| {
        Ok(match module.error() {
            Some(error) => PqcoreError::from_error(error),
            None => PqcoreError::OK,
        })
    });
    // SAFETY: `out` is non-null and valid for one write per the C contract.
    unsafe { write_result(result, out) }
}
