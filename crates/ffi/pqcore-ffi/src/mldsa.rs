//! ML-DSA services over the C ABI.
//!
//! Every exported function validates buffer descriptors before touching
//! pointers, writes outputs only after the service succeeds, and zeroizes
//! output buffers on failure. Secret keys are copied into zeroizing
//! [`SecretBytes`] containers and never logged.
//!
//! Claim boundary: the registry rows are `draft` and every service indicator is
//! `NonApproved`; these exports are not a FIPS 140-3 validation.

use pqcore_module::{
    MlDsa44PublicKey, MlDsa44Signature, MlDsa65PublicKey, MlDsa65Signature, MlDsa87PublicKey,
    MlDsa87Signature, Operational,
};
use pqcore_secret::{SecretBytes, zeroize_volatile};
use pqcore_types::Result;

use crate::error::{DETAIL_NULL_POINTER, PqcoreError};
use crate::ffi::{input_buffer, input_buffer_any, output_buffer};
use crate::handle::with_entry;
use crate::service::ServiceOutputView;
use crate::types::{PqcoreBuffer, PqcoreConstBuffer, PqcoreModule, PqcoreServiceOutput};

/// One ML-DSA parameter set behind the generic ABI helpers.
trait MlDsaParams {
    /// Public key length.
    const PUBLIC_KEY_BYTES: usize;
    /// Secret key length.
    const SECRET_KEY_BYTES: usize;
    /// Signature length.
    const SIGNATURE_BYTES: usize;

    fn keygen(
        operational: &mut Operational<'_>,
        public_key: &mut [u8],
        secret_key: &mut [u8],
    ) -> Result<ServiceOutputView>;

    fn sign(
        operational: &mut Operational<'_>,
        secret_key: &[u8],
        message: &[u8],
        context: &[u8],
        signature: &mut [u8],
    ) -> Result<ServiceOutputView>;

    fn verify(
        operational: &mut Operational<'_>,
        public_key: &[u8],
        message: &[u8],
        context: &[u8],
        signature: &[u8],
    ) -> Result<ServiceOutputView>;
}

macro_rules! mldsa_params {
    (
        $params:ident,
        $keygen_fn:ident,
        $sign_fn:ident,
        $verify_fn:ident,
        $pk_ty:ty,
        $sig_ty:ty,
        $pk_bytes:literal,
        $sk_bytes:literal,
        $sig_bytes:literal
    ) => {
        struct $params;

        impl MlDsaParams for $params {
            const PUBLIC_KEY_BYTES: usize = $pk_bytes;
            const SECRET_KEY_BYTES: usize = $sk_bytes;
            const SIGNATURE_BYTES: usize = $sig_bytes;

            fn keygen(
                operational: &mut Operational<'_>,
                public_key: &mut [u8],
                secret_key: &mut [u8],
            ) -> Result<ServiceOutputView> {
                let (public, secret, service) = operational.$keygen_fn()?;
                public_key.copy_from_slice(public.as_bytes());
                secret_key.copy_from_slice(secret.as_secret_slice());
                Ok(ServiceOutputView {
                    indicator: service.indicator(),
                    written: service.written(),
                })
            }

            fn sign(
                operational: &mut Operational<'_>,
                secret_key: &[u8],
                message: &[u8],
                context: &[u8],
                signature: &mut [u8],
            ) -> Result<ServiceOutputView> {
                let mut key = SecretBytes::<$sk_bytes>::zeroed();
                key.as_mut_secret_slice().copy_from_slice(secret_key);
                let (produced, service) = operational.$sign_fn(&key, message, context)?;
                signature.copy_from_slice(produced.as_bytes());
                Ok(ServiceOutputView {
                    indicator: service.indicator(),
                    written: service.written(),
                })
            }

            fn verify(
                operational: &mut Operational<'_>,
                public_key: &[u8],
                message: &[u8],
                context: &[u8],
                signature: &[u8],
            ) -> Result<ServiceOutputView> {
                let key = <$pk_ty>::from_bytes(public_key)?;
                let produced = <$sig_ty>::from_bytes(signature)?;
                let service = operational.$verify_fn(&key, message, context, &produced)?;
                Ok(ServiceOutputView {
                    indicator: service.indicator(),
                    written: service.written(),
                })
            }
        }
    };
}

mldsa_params!(
    MlDsa44Params,
    mldsa44_keygen,
    mldsa44_sign,
    mldsa44_verify,
    MlDsa44PublicKey,
    MlDsa44Signature,
    1312,
    2560,
    2420
);

mldsa_params!(
    MlDsa65Params,
    mldsa65_keygen,
    mldsa65_sign,
    mldsa65_verify,
    MlDsa65PublicKey,
    MlDsa65Signature,
    1952,
    4032,
    3309
);

mldsa_params!(
    MlDsa87Params,
    mldsa87_keygen,
    mldsa87_sign,
    mldsa87_verify,
    MlDsa87PublicKey,
    MlDsa87Signature,
    2592,
    4896,
    4627
);

const _: () = assert!(<MlDsa44Params as MlDsaParams>::PUBLIC_KEY_BYTES == 1312);
const _: () = assert!(<MlDsa65Params as MlDsaParams>::PUBLIC_KEY_BYTES == 1952);
const _: () = assert!(<MlDsa87Params as MlDsaParams>::PUBLIC_KEY_BYTES == 2592);

/// # Safety
///
/// The buffer descriptors must satisfy the contracts of [`output_buffer`].
unsafe fn keygen<P: MlDsaParams>(
    handle: PqcoreModule,
    public_key_out: PqcoreBuffer,
    secret_key_out: PqcoreBuffer,
    service_out: *mut PqcoreServiceOutput,
) -> PqcoreError {
    if service_out.is_null() {
        return PqcoreError::invalid_argument(DETAIL_NULL_POINTER);
    }
    // SAFETY: forwarded from the caller; exact lengths are validated here.
    let pk_out = match unsafe { output_buffer(public_key_out, P::PUBLIC_KEY_BYTES) } {
        Ok(buffer) => buffer,
        Err(error) => return PqcoreError::from_error(error),
    };
    // SAFETY: forwarded from the caller; the buffers must not alias.
    let sk_out = match unsafe { output_buffer(secret_key_out, P::SECRET_KEY_BYTES) } {
        Ok(buffer) => buffer,
        Err(error) => return PqcoreError::from_error(error),
    };
    match with_entry(handle, |entry| {
        let mut operational = entry.module.operational()?;
        P::keygen(&mut operational, &mut *pk_out, &mut *sk_out)
    }) {
        Ok(service) => {
            // SAFETY: `service_out` is non-null and valid for one write.
            unsafe { service_out.write(service.into_c()) };
            PqcoreError::OK
        }
        Err(error) => {
            zeroize_volatile(pk_out);
            zeroize_volatile(sk_out);
            PqcoreError::from_error(error)
        }
    }
}

/// # Safety
///
/// Every descriptor must satisfy its buffer contract and the buffers must not
/// alias.
unsafe fn sign<P: MlDsaParams>(
    handle: PqcoreModule,
    secret_key: PqcoreConstBuffer,
    message: PqcoreConstBuffer,
    context: PqcoreConstBuffer,
    signature_out: PqcoreBuffer,
    service_out: *mut PqcoreServiceOutput,
) -> PqcoreError {
    if service_out.is_null() {
        return PqcoreError::invalid_argument(DETAIL_NULL_POINTER);
    }
    // SAFETY: forwarded from the caller; exact lengths are validated here.
    let sk_in = match unsafe { input_buffer(secret_key, P::SECRET_KEY_BYTES) } {
        Ok(buffer) => buffer,
        Err(error) => return PqcoreError::from_error(error),
    };
    // SAFETY: forwarded from the caller.
    let message = match unsafe { input_buffer_any(message) } {
        Ok(buffer) => buffer,
        Err(error) => return PqcoreError::from_error(error),
    };
    // SAFETY: forwarded from the caller.
    let context = match unsafe { input_buffer_any(context) } {
        Ok(buffer) => buffer,
        Err(error) => return PqcoreError::from_error(error),
    };
    // SAFETY: forwarded from the caller; the output must not alias the inputs.
    let sig_out = match unsafe { output_buffer(signature_out, P::SIGNATURE_BYTES) } {
        Ok(buffer) => buffer,
        Err(error) => return PqcoreError::from_error(error),
    };
    match with_entry(handle, |entry| {
        let mut operational = entry.module.operational()?;
        P::sign(&mut operational, sk_in, message, context, &mut *sig_out)
    }) {
        Ok(service) => {
            // SAFETY: `service_out` is non-null and valid for one write.
            unsafe { service_out.write(service.into_c()) };
            PqcoreError::OK
        }
        Err(error) => {
            zeroize_volatile(sig_out);
            PqcoreError::from_error(error)
        }
    }
}

/// # Safety
///
/// Every descriptor must satisfy its buffer contract.
unsafe fn verify<P: MlDsaParams>(
    handle: PqcoreModule,
    public_key: PqcoreConstBuffer,
    message: PqcoreConstBuffer,
    context: PqcoreConstBuffer,
    signature: PqcoreConstBuffer,
    service_out: *mut PqcoreServiceOutput,
) -> PqcoreError {
    if service_out.is_null() {
        return PqcoreError::invalid_argument(DETAIL_NULL_POINTER);
    }
    // SAFETY: forwarded from the caller; exact lengths are validated here.
    let pk_in = match unsafe { input_buffer(public_key, P::PUBLIC_KEY_BYTES) } {
        Ok(buffer) => buffer,
        Err(error) => return PqcoreError::from_error(error),
    };
    // SAFETY: forwarded from the caller.
    let message = match unsafe { input_buffer_any(message) } {
        Ok(buffer) => buffer,
        Err(error) => return PqcoreError::from_error(error),
    };
    // SAFETY: forwarded from the caller.
    let context = match unsafe { input_buffer_any(context) } {
        Ok(buffer) => buffer,
        Err(error) => return PqcoreError::from_error(error),
    };
    // SAFETY: forwarded from the caller.
    let sig_in = match unsafe { input_buffer(signature, P::SIGNATURE_BYTES) } {
        Ok(buffer) => buffer,
        Err(error) => return PqcoreError::from_error(error),
    };
    match with_entry(handle, |entry| {
        let mut operational = entry.module.operational()?;
        P::verify(&mut operational, pk_in, message, context, sig_in)
    }) {
        Ok(service) => {
            // SAFETY: `service_out` is non-null and valid for one write.
            unsafe { service_out.write(service.into_c()) };
            PqcoreError::OK
        }
        Err(error) => PqcoreError::from_error(error),
    }
}

/// Generates an ML-DSA-44 key pair from the module DRBG.
///
/// `public_key_out` must be 1312 bytes and `secret_key_out` 2560 bytes. The
/// secret key buffer is caller-owned and must be scrubbed by the caller. On
/// failure both buffers are zeroized.
///
/// # Safety
///
/// Both descriptors must reference live, non-overlapping buffers of their
/// stated lengths, and `service_out` must be valid for one write.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pqcore_mldsa44_keygen(
    handle: PqcoreModule,
    public_key_out: PqcoreBuffer,
    secret_key_out: PqcoreBuffer,
    service_out: *mut PqcoreServiceOutput,
) -> PqcoreError {
    // SAFETY: forwarded from the caller and documented above.
    unsafe { keygen::<MlDsa44Params>(handle, public_key_out, secret_key_out, service_out) }
}

/// Signs a message with an ML-DSA-44 secret key.
///
/// The secret key must be 2560 bytes and the signature output 2420 bytes. The
/// message and context are arbitrary-length inputs; the context must be at
/// most 255 bytes. On failure the signature buffer is zeroized.
///
/// # Safety
///
/// Every descriptor must reference a live buffer of its stated length, the
/// buffers must not alias, and `service_out` must be valid for one write.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pqcore_mldsa44_sign(
    handle: PqcoreModule,
    secret_key: PqcoreConstBuffer,
    message: PqcoreConstBuffer,
    context: PqcoreConstBuffer,
    signature_out: PqcoreBuffer,
    service_out: *mut PqcoreServiceOutput,
) -> PqcoreError {
    // SAFETY: forwarded from the caller and documented above.
    unsafe {
        sign::<MlDsa44Params>(
            handle,
            secret_key,
            message,
            context,
            signature_out,
            service_out,
        )
    }
}

/// Verifies an ML-DSA-44 signature.
///
/// The public key must be 1312 bytes and the signature 2420 bytes. An invalid
/// signature returns [`PQCORE_AUTHENTICATION_FAILED`](crate::PQCORE_AUTHENTICATION_FAILED)
/// and writes no service output.
///
/// # Safety
///
/// Every descriptor must reference a live buffer of its stated length, and
/// `service_out` must be valid for one write.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pqcore_mldsa44_verify(
    handle: PqcoreModule,
    public_key: PqcoreConstBuffer,
    message: PqcoreConstBuffer,
    context: PqcoreConstBuffer,
    signature: PqcoreConstBuffer,
    service_out: *mut PqcoreServiceOutput,
) -> PqcoreError {
    // SAFETY: forwarded from the caller and documented above.
    unsafe { verify::<MlDsa44Params>(handle, public_key, message, context, signature, service_out) }
}

/// Generates an ML-DSA-65 key pair from the module DRBG.
///
/// `public_key_out` must be 1952 bytes and `secret_key_out` 4032 bytes. The
/// secret key buffer is caller-owned and must be scrubbed by the caller. On
/// failure both buffers are zeroized.
///
/// # Safety
///
/// Both descriptors must reference live, non-overlapping buffers of their
/// stated lengths, and `service_out` must be valid for one write.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pqcore_mldsa65_keygen(
    handle: PqcoreModule,
    public_key_out: PqcoreBuffer,
    secret_key_out: PqcoreBuffer,
    service_out: *mut PqcoreServiceOutput,
) -> PqcoreError {
    // SAFETY: forwarded from the caller and documented above.
    unsafe { keygen::<MlDsa65Params>(handle, public_key_out, secret_key_out, service_out) }
}

/// Signs a message with an ML-DSA-65 secret key.
///
/// The secret key must be 4032 bytes and the signature output 3309 bytes. The
/// message and context are arbitrary-length inputs; the context must be at
/// most 255 bytes. On failure the signature buffer is zeroized.
///
/// # Safety
///
/// Every descriptor must reference a live buffer of its stated length, the
/// buffers must not alias, and `service_out` must be valid for one write.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pqcore_mldsa65_sign(
    handle: PqcoreModule,
    secret_key: PqcoreConstBuffer,
    message: PqcoreConstBuffer,
    context: PqcoreConstBuffer,
    signature_out: PqcoreBuffer,
    service_out: *mut PqcoreServiceOutput,
) -> PqcoreError {
    // SAFETY: forwarded from the caller and documented above.
    unsafe {
        sign::<MlDsa65Params>(
            handle,
            secret_key,
            message,
            context,
            signature_out,
            service_out,
        )
    }
}

/// Verifies an ML-DSA-65 signature.
///
/// The public key must be 1952 bytes and the signature 3309 bytes. An invalid
/// signature returns [`PQCORE_AUTHENTICATION_FAILED`](crate::PQCORE_AUTHENTICATION_FAILED)
/// and writes no service output.
///
/// # Safety
///
/// Every descriptor must reference a live buffer of its stated length, and
/// `service_out` must be valid for one write.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pqcore_mldsa65_verify(
    handle: PqcoreModule,
    public_key: PqcoreConstBuffer,
    message: PqcoreConstBuffer,
    context: PqcoreConstBuffer,
    signature: PqcoreConstBuffer,
    service_out: *mut PqcoreServiceOutput,
) -> PqcoreError {
    // SAFETY: forwarded from the caller and documented above.
    unsafe { verify::<MlDsa65Params>(handle, public_key, message, context, signature, service_out) }
}

/// Generates an ML-DSA-87 key pair from the module DRBG.
///
/// `public_key_out` must be 2592 bytes and `secret_key_out` 4896 bytes. The
/// secret key buffer is caller-owned and must be scrubbed by the caller. On
/// failure both buffers are zeroized.
///
/// # Safety
///
/// Both descriptors must reference live, non-overlapping buffers of their
/// stated lengths, and `service_out` must be valid for one write.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pqcore_mldsa87_keygen(
    handle: PqcoreModule,
    public_key_out: PqcoreBuffer,
    secret_key_out: PqcoreBuffer,
    service_out: *mut PqcoreServiceOutput,
) -> PqcoreError {
    // SAFETY: forwarded from the caller and documented above.
    unsafe { keygen::<MlDsa87Params>(handle, public_key_out, secret_key_out, service_out) }
}

/// Signs a message with an ML-DSA-87 secret key.
///
/// The secret key must be 4896 bytes and the signature output 4627 bytes. The
/// message and context are arbitrary-length inputs; the context must be at
/// most 255 bytes. On failure the signature buffer is zeroized.
///
/// # Safety
///
/// Every descriptor must reference a live buffer of its stated length, the
/// buffers must not alias, and `service_out` must be valid for one write.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pqcore_mldsa87_sign(
    handle: PqcoreModule,
    secret_key: PqcoreConstBuffer,
    message: PqcoreConstBuffer,
    context: PqcoreConstBuffer,
    signature_out: PqcoreBuffer,
    service_out: *mut PqcoreServiceOutput,
) -> PqcoreError {
    // SAFETY: forwarded from the caller and documented above.
    unsafe {
        sign::<MlDsa87Params>(
            handle,
            secret_key,
            message,
            context,
            signature_out,
            service_out,
        )
    }
}

/// Verifies an ML-DSA-87 signature.
///
/// The public key must be 2592 bytes and the signature 4627 bytes. An invalid
/// signature returns [`PQCORE_AUTHENTICATION_FAILED`](crate::PQCORE_AUTHENTICATION_FAILED)
/// and writes no service output.
///
/// # Safety
///
/// Every descriptor must reference a live buffer of its stated length, and
/// `service_out` must be valid for one write.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pqcore_mldsa87_verify(
    handle: PqcoreModule,
    public_key: PqcoreConstBuffer,
    message: PqcoreConstBuffer,
    context: PqcoreConstBuffer,
    signature: PqcoreConstBuffer,
    service_out: *mut PqcoreServiceOutput,
) -> PqcoreError {
    // SAFETY: forwarded from the caller and documented above.
    unsafe { verify::<MlDsa87Params>(handle, public_key, message, context, signature, service_out) }
}
