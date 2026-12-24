//! ML-KEM services over the C ABI.
//!
//! Every exported function validates buffer descriptors before touching
//! pointers, writes outputs only after the service succeeds, and zeroizes
//! output buffers on failure. Secret keys are copied into zeroizing
//! [`SecretBytes`] containers and never logged.
//!
//! Claim boundary: the registry rows are `draft` and every service indicator is
//! `NonApproved`; these exports are not a FIPS 140-3 validation.

use pqcore_module::{
    MlKem512, MlKem512Ciphertext, MlKem512EncapsulationKey, MlKem768, MlKem768Ciphertext,
    MlKem768EncapsulationKey, MlKem1024, MlKem1024Ciphertext, MlKem1024EncapsulationKey,
    Operational,
};
use pqcore_secret::{SecretBytes, zeroize_volatile};
use pqcore_types::Result;
use pqcore_types::traits::Kem;

use crate::error::{DETAIL_NULL_POINTER, PqcoreError};
use crate::ffi::{input_buffer, output_buffer};
use crate::handle::with_entry;
use crate::service::ServiceOutputView;
use crate::types::{PqcoreBuffer, PqcoreConstBuffer, PqcoreModule, PqcoreServiceOutput};

/// One ML-KEM parameter set behind the generic ABI helpers.
trait MlKemParams {
    /// Encapsulation key length.
    const ENCAPSULATION_KEY_BYTES: usize;
    /// Decapsulation key length.
    const DECAPSULATION_KEY_BYTES: usize;
    /// Ciphertext length.
    const CIPHERTEXT_BYTES: usize;
    /// Shared-secret length.
    const SHARED_SECRET_BYTES: usize;

    fn keygen(
        operational: &mut Operational<'_>,
        encapsulation_key: &mut [u8],
        decapsulation_key: &mut [u8],
    ) -> Result<ServiceOutputView>;

    fn encaps(
        operational: &mut Operational<'_>,
        encapsulation_key: &[u8],
        ciphertext: &mut [u8],
        shared_secret: &mut [u8],
    ) -> Result<ServiceOutputView>;

    fn decaps(
        operational: &mut Operational<'_>,
        decapsulation_key: &[u8],
        ciphertext: &[u8],
        shared_secret: &mut [u8],
    ) -> Result<ServiceOutputView>;
}

macro_rules! mlkem_params {
    (
        $params:ident,
        $keygen_fn:ident,
        $encaps_fn:ident,
        $decaps_fn:ident,
        $ek_ty:ty,
        $ct_ty:ty,
        $ek_bytes:literal,
        $dk_bytes:literal,
        $ct_bytes:literal
    ) => {
        struct $params;

        impl MlKemParams for $params {
            const ENCAPSULATION_KEY_BYTES: usize = $ek_bytes;
            const DECAPSULATION_KEY_BYTES: usize = $dk_bytes;
            const CIPHERTEXT_BYTES: usize = $ct_bytes;
            const SHARED_SECRET_BYTES: usize = 32;

            fn keygen(
                operational: &mut Operational<'_>,
                encapsulation_key: &mut [u8],
                decapsulation_key: &mut [u8],
            ) -> Result<ServiceOutputView> {
                let (public, secret, service) = operational.$keygen_fn()?;
                encapsulation_key.copy_from_slice(public.as_bytes());
                decapsulation_key.copy_from_slice(secret.as_secret_slice());
                Ok(ServiceOutputView {
                    indicator: service.indicator(),
                    written: service.written(),
                })
            }

            fn encaps(
                operational: &mut Operational<'_>,
                encapsulation_key: &[u8],
                ciphertext: &mut [u8],
                shared_secret: &mut [u8],
            ) -> Result<ServiceOutputView> {
                let key = <$ek_ty>::from_bytes(encapsulation_key)?;
                let (encrypted, secret, service) = operational.$encaps_fn(&key)?;
                ciphertext.copy_from_slice(encrypted.as_bytes());
                shared_secret.copy_from_slice(secret.as_secret_slice());
                Ok(ServiceOutputView {
                    indicator: service.indicator(),
                    written: service.written(),
                })
            }

            fn decaps(
                operational: &mut Operational<'_>,
                decapsulation_key: &[u8],
                ciphertext: &[u8],
                shared_secret: &mut [u8],
            ) -> Result<ServiceOutputView> {
                let mut key = SecretBytes::<$dk_bytes>::zeroed();
                key.as_mut_secret_slice().copy_from_slice(decapsulation_key);
                let encrypted = <$ct_ty>::from_bytes(ciphertext)?;
                let (secret, service) = operational.$decaps_fn(&key, &encrypted)?;
                shared_secret.copy_from_slice(secret.as_secret_slice());
                Ok(ServiceOutputView {
                    indicator: service.indicator(),
                    written: service.written(),
                })
            }
        }
    };
}

mlkem_params!(
    MlKem512Params,
    mlkem512_keygen,
    mlkem512_encaps,
    mlkem512_decaps,
    MlKem512EncapsulationKey,
    MlKem512Ciphertext,
    800,
    1632,
    768
);

mlkem_params!(
    MlKem768Params,
    mlkem768_keygen,
    mlkem768_encaps,
    mlkem768_decaps,
    MlKem768EncapsulationKey,
    MlKem768Ciphertext,
    1184,
    2400,
    1088
);

mlkem_params!(
    MlKem1024Params,
    mlkem1024_keygen,
    mlkem1024_encaps,
    mlkem1024_decaps,
    MlKem1024EncapsulationKey,
    MlKem1024Ciphertext,
    1568,
    3168,
    1568
);

const _: () = assert!(<MlKem512Params as MlKemParams>::ENCAPSULATION_KEY_BYTES == 800);
const _: () = assert!(<MlKem768Params as MlKemParams>::ENCAPSULATION_KEY_BYTES == 1184);
const _: () = assert!(<MlKem1024Params as MlKemParams>::ENCAPSULATION_KEY_BYTES == 1568);
const _: () = assert!(
    <MlKem512Params as MlKemParams>::SHARED_SECRET_BYTES
        == <MlKem768Params as MlKemParams>::SHARED_SECRET_BYTES
);
const _: () = assert!(
    <MlKem768Params as MlKemParams>::SHARED_SECRET_BYTES
        == <MlKem1024Params as MlKemParams>::SHARED_SECRET_BYTES
);
// The parameter-set markers implement the shared `Kem` trait: this ties each
// ABI instantiation to a real algorithm implementation.
const _: () = assert!(<MlKem512 as Kem>::CIPHERTEXT_BYTES == 768);
const _: () = assert!(<MlKem768 as Kem>::CIPHERTEXT_BYTES == 1088);
const _: () = assert!(<MlKem1024 as Kem>::CIPHERTEXT_BYTES == 1568);

/// # Safety
///
/// The buffer descriptors must satisfy the contracts of `output_buffer`.
unsafe fn keygen<P: MlKemParams>(
    handle: PqcoreModule,
    encapsulation_key_out: PqcoreBuffer,
    decapsulation_key_out: PqcoreBuffer,
    service_out: *mut PqcoreServiceOutput,
) -> PqcoreError {
    if service_out.is_null() {
        return PqcoreError::invalid_argument(DETAIL_NULL_POINTER);
    }
    // SAFETY: forwarded from the caller; exact lengths are validated here.
    let ek_out = match unsafe { output_buffer(encapsulation_key_out, P::ENCAPSULATION_KEY_BYTES) } {
        Ok(buffer) => buffer,
        Err(error) => return PqcoreError::from_error(error),
    };
    // SAFETY: forwarded from the caller; the buffers must not alias.
    let dk_out = match unsafe { output_buffer(decapsulation_key_out, P::DECAPSULATION_KEY_BYTES) } {
        Ok(buffer) => buffer,
        Err(error) => return PqcoreError::from_error(error),
    };
    match with_entry(handle, |module| {
        let mut operational = module.operational()?;
        P::keygen(&mut operational, &mut *ek_out, &mut *dk_out)
    }) {
        Ok(service) => {
            // SAFETY: `service_out` is non-null and valid for one write.
            unsafe { service_out.write(service.into_c()) };
            PqcoreError::OK
        }
        Err(error) => {
            zeroize_volatile(ek_out);
            zeroize_volatile(dk_out);
            PqcoreError::from_error(error)
        }
    }
}

/// # Safety
///
/// The input descriptor must satisfy the contract of [`input_buffer`], the
/// output descriptors those of `output_buffer`, and the buffers must not
/// alias.
unsafe fn encaps<P: MlKemParams>(
    handle: PqcoreModule,
    encapsulation_key: PqcoreConstBuffer,
    ciphertext_out: PqcoreBuffer,
    shared_secret_out: PqcoreBuffer,
    service_out: *mut PqcoreServiceOutput,
) -> PqcoreError {
    if service_out.is_null() {
        return PqcoreError::invalid_argument(DETAIL_NULL_POINTER);
    }
    // SAFETY: forwarded from the caller; exact lengths are validated here.
    let ek_in = match unsafe { input_buffer(encapsulation_key, P::ENCAPSULATION_KEY_BYTES) } {
        Ok(buffer) => buffer,
        Err(error) => return PqcoreError::from_error(error),
    };
    // SAFETY: forwarded from the caller.
    let ct_out = match unsafe { output_buffer(ciphertext_out, P::CIPHERTEXT_BYTES) } {
        Ok(buffer) => buffer,
        Err(error) => return PqcoreError::from_error(error),
    };
    // SAFETY: forwarded from the caller.
    let ss_out = match unsafe { output_buffer(shared_secret_out, P::SHARED_SECRET_BYTES) } {
        Ok(buffer) => buffer,
        Err(error) => return PqcoreError::from_error(error),
    };
    match with_entry(handle, |module| {
        let mut operational = module.operational()?;
        P::encaps(&mut operational, ek_in, &mut *ct_out, &mut *ss_out)
    }) {
        Ok(service) => {
            // SAFETY: `service_out` is non-null and valid for one write.
            unsafe { service_out.write(service.into_c()) };
            PqcoreError::OK
        }
        Err(error) => {
            zeroize_volatile(ct_out);
            zeroize_volatile(ss_out);
            PqcoreError::from_error(error)
        }
    }
}

/// # Safety
///
/// The input descriptors must satisfy the contract of [`input_buffer`], the
/// output descriptor that of `output_buffer`, and the buffers must not
/// alias.
unsafe fn decaps<P: MlKemParams>(
    handle: PqcoreModule,
    decapsulation_key: PqcoreConstBuffer,
    ciphertext: PqcoreConstBuffer,
    shared_secret_out: PqcoreBuffer,
    service_out: *mut PqcoreServiceOutput,
) -> PqcoreError {
    if service_out.is_null() {
        return PqcoreError::invalid_argument(DETAIL_NULL_POINTER);
    }
    // SAFETY: forwarded from the caller; exact lengths are validated here.
    let dk_in = match unsafe { input_buffer(decapsulation_key, P::DECAPSULATION_KEY_BYTES) } {
        Ok(buffer) => buffer,
        Err(error) => return PqcoreError::from_error(error),
    };
    // SAFETY: forwarded from the caller.
    let ct_in = match unsafe { input_buffer(ciphertext, P::CIPHERTEXT_BYTES) } {
        Ok(buffer) => buffer,
        Err(error) => return PqcoreError::from_error(error),
    };
    // SAFETY: forwarded from the caller.
    let ss_out = match unsafe { output_buffer(shared_secret_out, P::SHARED_SECRET_BYTES) } {
        Ok(buffer) => buffer,
        Err(error) => return PqcoreError::from_error(error),
    };
    match with_entry(handle, |module| {
        let mut operational = module.operational()?;
        P::decaps(&mut operational, dk_in, ct_in, &mut *ss_out)
    }) {
        Ok(service) => {
            // SAFETY: `service_out` is non-null and valid for one write.
            unsafe { service_out.write(service.into_c()) };
            PqcoreError::OK
        }
        Err(error) => {
            zeroize_volatile(ss_out);
            PqcoreError::from_error(error)
        }
    }
}

/// Generates an ML-KEM-512 key pair from the module DRBG.
///
/// `encapsulation_key_out` must be 800 bytes and `decapsulation_key_out` 1632
/// bytes. The secret key buffer is caller-owned and must be scrubbed by the
/// caller. On failure both buffers are zeroized.
///
/// # Safety
///
/// Both descriptors must reference live, non-overlapping buffers of their
/// stated lengths, and `service_out` must be valid for one write.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pqcore_mlkem512_keygen(
    handle: PqcoreModule,
    encapsulation_key_out: PqcoreBuffer,
    decapsulation_key_out: PqcoreBuffer,
    service_out: *mut PqcoreServiceOutput,
) -> PqcoreError {
    // SAFETY: forwarded from the caller and documented above.
    unsafe {
        keygen::<MlKem512Params>(
            handle,
            encapsulation_key_out,
            decapsulation_key_out,
            service_out,
        )
    }
}

/// Encapsulates a shared secret with an ML-KEM-512 key.
///
/// The key must be 800 bytes, the ciphertext output 768 bytes, and the
/// shared-secret output 32 bytes. On failure the outputs are zeroized.
///
/// # Safety
///
/// Every descriptor must reference a live buffer of its stated length, the
/// buffers must not alias, and `service_out` must be valid for one write.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pqcore_mlkem512_encaps(
    handle: PqcoreModule,
    encapsulation_key: PqcoreConstBuffer,
    ciphertext_out: PqcoreBuffer,
    shared_secret_out: PqcoreBuffer,
    service_out: *mut PqcoreServiceOutput,
) -> PqcoreError {
    // SAFETY: forwarded from the caller and documented above.
    unsafe {
        encaps::<MlKem512Params>(
            handle,
            encapsulation_key,
            ciphertext_out,
            shared_secret_out,
            service_out,
        )
    }
}

/// Decapsulates an ML-KEM-512 ciphertext.
///
/// The decapsulation key must be 1632 bytes and the ciphertext 768 bytes. The
/// key is copied into a zeroizing container. On failure the shared-secret
/// buffer is zeroized.
///
/// # Safety
///
/// Every descriptor must reference a live buffer of its stated length, the
/// buffers must not alias, and `service_out` must be valid for one write.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pqcore_mlkem512_decaps(
    handle: PqcoreModule,
    decapsulation_key: PqcoreConstBuffer,
    ciphertext: PqcoreConstBuffer,
    shared_secret_out: PqcoreBuffer,
    service_out: *mut PqcoreServiceOutput,
) -> PqcoreError {
    // SAFETY: forwarded from the caller and documented above.
    unsafe {
        decaps::<MlKem512Params>(
            handle,
            decapsulation_key,
            ciphertext,
            shared_secret_out,
            service_out,
        )
    }
}

/// Generates an ML-KEM-768 key pair from the module DRBG.
///
/// `encapsulation_key_out` must be 1184 bytes and `decapsulation_key_out` 2400
/// bytes. The secret key buffer is caller-owned and must be scrubbed by the
/// caller. On failure both buffers are zeroized.
///
/// # Safety
///
/// Both descriptors must reference live, non-overlapping buffers of their
/// stated lengths, and `service_out` must be valid for one write.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pqcore_mlkem768_keygen(
    handle: PqcoreModule,
    encapsulation_key_out: PqcoreBuffer,
    decapsulation_key_out: PqcoreBuffer,
    service_out: *mut PqcoreServiceOutput,
) -> PqcoreError {
    // SAFETY: forwarded from the caller and documented above.
    unsafe {
        keygen::<MlKem768Params>(
            handle,
            encapsulation_key_out,
            decapsulation_key_out,
            service_out,
        )
    }
}

/// Encapsulates a shared secret with an ML-KEM-768 key.
///
/// The key must be 1184 bytes, the ciphertext output 1088 bytes, and the
/// shared-secret output 32 bytes. On failure the outputs are zeroized.
///
/// # Safety
///
/// Every descriptor must reference a live buffer of its stated length, the
/// buffers must not alias, and `service_out` must be valid for one write.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pqcore_mlkem768_encaps(
    handle: PqcoreModule,
    encapsulation_key: PqcoreConstBuffer,
    ciphertext_out: PqcoreBuffer,
    shared_secret_out: PqcoreBuffer,
    service_out: *mut PqcoreServiceOutput,
) -> PqcoreError {
    // SAFETY: forwarded from the caller and documented above.
    unsafe {
        encaps::<MlKem768Params>(
            handle,
            encapsulation_key,
            ciphertext_out,
            shared_secret_out,
            service_out,
        )
    }
}

/// Decapsulates an ML-KEM-768 ciphertext.
///
/// The decapsulation key must be 2400 bytes and the ciphertext 1088 bytes. The
/// key is copied into a zeroizing container. On failure the shared-secret
/// buffer is zeroized.
///
/// # Safety
///
/// Every descriptor must reference a live buffer of its stated length, the
/// buffers must not alias, and `service_out` must be valid for one write.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pqcore_mlkem768_decaps(
    handle: PqcoreModule,
    decapsulation_key: PqcoreConstBuffer,
    ciphertext: PqcoreConstBuffer,
    shared_secret_out: PqcoreBuffer,
    service_out: *mut PqcoreServiceOutput,
) -> PqcoreError {
    // SAFETY: forwarded from the caller and documented above.
    unsafe {
        decaps::<MlKem768Params>(
            handle,
            decapsulation_key,
            ciphertext,
            shared_secret_out,
            service_out,
        )
    }
}

/// Generates an ML-KEM-1024 key pair from the module DRBG.
///
/// `encapsulation_key_out` must be 1568 bytes and `decapsulation_key_out` 3168
/// bytes. The secret key buffer is caller-owned and must be scrubbed by the
/// caller. On failure both buffers are zeroized.
///
/// # Safety
///
/// Both descriptors must reference live, non-overlapping buffers of their
/// stated lengths, and `service_out` must be valid for one write.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pqcore_mlkem1024_keygen(
    handle: PqcoreModule,
    encapsulation_key_out: PqcoreBuffer,
    decapsulation_key_out: PqcoreBuffer,
    service_out: *mut PqcoreServiceOutput,
) -> PqcoreError {
    // SAFETY: forwarded from the caller and documented above.
    unsafe {
        keygen::<MlKem1024Params>(
            handle,
            encapsulation_key_out,
            decapsulation_key_out,
            service_out,
        )
    }
}

/// Encapsulates a shared secret with an ML-KEM-1024 key.
///
/// The key must be 1568 bytes, the ciphertext output 1568 bytes, and the
/// shared-secret output 32 bytes. On failure the outputs are zeroized.
///
/// # Safety
///
/// Every descriptor must reference a live buffer of its stated length, the
/// buffers must not alias, and `service_out` must be valid for one write.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pqcore_mlkem1024_encaps(
    handle: PqcoreModule,
    encapsulation_key: PqcoreConstBuffer,
    ciphertext_out: PqcoreBuffer,
    shared_secret_out: PqcoreBuffer,
    service_out: *mut PqcoreServiceOutput,
) -> PqcoreError {
    // SAFETY: forwarded from the caller and documented above.
    unsafe {
        encaps::<MlKem1024Params>(
            handle,
            encapsulation_key,
            ciphertext_out,
            shared_secret_out,
            service_out,
        )
    }
}

/// Decapsulates an ML-KEM-1024 ciphertext.
///
/// The decapsulation key must be 3168 bytes and the ciphertext 1568 bytes. The
/// key is copied into a zeroizing container. On failure the shared-secret
/// buffer is zeroized.
///
/// # Safety
///
/// Every descriptor must reference a live buffer of its stated length, the
/// buffers must not alias, and `service_out` must be valid for one write.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pqcore_mlkem1024_decaps(
    handle: PqcoreModule,
    decapsulation_key: PqcoreConstBuffer,
    ciphertext: PqcoreConstBuffer,
    shared_secret_out: PqcoreBuffer,
    service_out: *mut PqcoreServiceOutput,
) -> PqcoreError {
    // SAFETY: forwarded from the caller and documented above.
    unsafe {
        decaps::<MlKem1024Params>(
            handle,
            decapsulation_key,
            ciphertext,
            shared_secret_out,
            service_out,
        )
    }
}

fn export_public(
    handle: PqcoreModule,
    dk_bytes: usize,
    ek_bytes: usize,
    decapsulation_key: PqcoreConstBuffer,
    encapsulation_key_out: PqcoreBuffer,
    service_out: *mut PqcoreServiceOutput,
    validate: fn(&[u8]) -> Result<()>,
) -> PqcoreError {
    if service_out.is_null() {
        return PqcoreError::invalid_argument(DETAIL_NULL_POINTER);
    }
    // SAFETY: forwarded from caller; exact lengths validated here.
    let dk_in = match unsafe { input_buffer(decapsulation_key, dk_bytes) } {
        Ok(buffer) => buffer,
        Err(error) => return PqcoreError::from_error(error),
    };
    // SAFETY: forwarded from caller.
    let ek_out = match unsafe { output_buffer(encapsulation_key_out, ek_bytes) } {
        Ok(buffer) => buffer,
        Err(error) => return PqcoreError::from_error(error),
    };
    let dk_pke_len = match ek_bytes.checked_sub(32) {
        Some(v) => v,
        None => return PqcoreError::from_error(pqcore_types::Error::invalid_length(0x1301_u32)),
    };
    let end = match dk_pke_len.checked_add(ek_bytes) {
        Some(v) => v,
        None => return PqcoreError::from_error(pqcore_types::Error::invalid_length(0x1301_u32)),
    };
    let ek = match dk_in.get(dk_pke_len..end) {
        Some(v) => v,
        None => {
            zeroize_volatile(ek_out);
            return PqcoreError::from_error(pqcore_types::Error::invalid_length(0x1301_u32));
        }
    };
    match with_entry(handle, |module| {
        let _operational = module.operational()?;
        validate(ek)?;
        Ok(ServiceOutputView {
            indicator: pqcore_types::ServiceIndicator::NonApproved,
            written: u32::try_from(ek_bytes)
                .map_err(|_| pqcore_types::Error::overflow(0x1301_u32))?,
        })
    }) {
        Ok(service) => {
            ek_out.copy_from_slice(ek);
            // SAFETY: `service_out` is non-null and valid for one write.
            unsafe { service_out.write(service.into_c()) };
            PqcoreError::OK
        }
        Err(error) => {
            zeroize_volatile(ek_out);
            PqcoreError::from_error(error)
        }
    }
}

/// Exports the ML-KEM-512 encapsulation key embedded in a decapsulation key.
///
/// # Safety
///
/// `decapsulation_key` must reference a 1632-byte buffer, `encapsulation_key_out`
/// an 800-byte writable buffer, and `service_out` must be valid for one write.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pqcore_mlkem512_export_public(
    handle: PqcoreModule,
    decapsulation_key: PqcoreConstBuffer,
    encapsulation_key_out: PqcoreBuffer,
    service_out: *mut PqcoreServiceOutput,
) -> PqcoreError {
    export_public(
        handle,
        1632,
        800,
        decapsulation_key,
        encapsulation_key_out,
        service_out,
        MlKem512::validate_encapsulation_key,
    )
}

/// Exports the ML-KEM-768 encapsulation key embedded in a decapsulation key.
///
/// # Safety
///
/// `decapsulation_key` must reference a 2400-byte buffer, `encapsulation_key_out`
/// an 1184-byte writable buffer, and `service_out` must be valid for one write.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pqcore_mlkem768_export_public(
    handle: PqcoreModule,
    decapsulation_key: PqcoreConstBuffer,
    encapsulation_key_out: PqcoreBuffer,
    service_out: *mut PqcoreServiceOutput,
) -> PqcoreError {
    export_public(
        handle,
        2400,
        1184,
        decapsulation_key,
        encapsulation_key_out,
        service_out,
        MlKem768::validate_encapsulation_key,
    )
}

/// Exports the ML-KEM-1024 encapsulation key embedded in a decapsulation key.
///
/// # Safety
///
/// `decapsulation_key` must reference a 3168-byte buffer, `encapsulation_key_out`
/// a 1568-byte writable buffer, and `service_out` must be valid for one write.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pqcore_mlkem1024_export_public(
    handle: PqcoreModule,
    decapsulation_key: PqcoreConstBuffer,
    encapsulation_key_out: PqcoreBuffer,
    service_out: *mut PqcoreServiceOutput,
) -> PqcoreError {
    export_public(
        handle,
        3168,
        1568,
        decapsulation_key,
        encapsulation_key_out,
        service_out,
        MlKem1024::validate_encapsulation_key,
    )
}
