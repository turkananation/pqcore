//! SLH-DSA services over the C ABI.
//!
//! Every exported function validates buffer descriptors before touching
//! pointers, writes outputs only after the service succeeds, and zeroizes
//! output buffers on failure. Secret keys are copied into zeroizing
//! [`SecretBytes`] containers and never logged.
//!
//! Naming: `pqcore_slhdsa<level><f|s>_*` is the SHA-2 family and
//! `pqcore_slhdsa_shake<level><f|s>_*` the SHAKE family. The wrappers are
//! written out (not macro-generated) so cbindgen can see every export.
//!
//! Claim boundary: the registry rows are `draft` and every service indicator
//! is `NonApproved`; these exports are not a FIPS 140-3 validation.

use pqcore_module::Operational;
use pqcore_secret::{SecretBytes, zeroize_volatile};
use pqcore_types::Result;

use crate::error::{DETAIL_NULL_POINTER, PqcoreError};
use crate::ffi::{input_buffer, input_buffer_any, output_buffer};
use crate::handle::with_entry;
use crate::service::ServiceOutputView;
use crate::types::{PqcoreBuffer, PqcoreConstBuffer, PqcoreModule, PqcoreServiceOutput};

/// One SLH-DSA parameter set behind the generic ABI helpers.
trait SlhDsaSet {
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

macro_rules! slhdsa_set {
    (
        $params:ident,
        $module_keygen:ident,
        $module_sign:ident,
        $module_verify:ident,
        $pk_ty:ty,
        $sig_ty:ty,
        $pk_bytes:literal,
        $sk_bytes:literal,
        $sig_bytes:literal
    ) => {
        struct $params;

        impl SlhDsaSet for $params {
            const PUBLIC_KEY_BYTES: usize = $pk_bytes;
            const SECRET_KEY_BYTES: usize = $sk_bytes;
            const SIGNATURE_BYTES: usize = $sig_bytes;

            fn keygen(
                operational: &mut Operational<'_>,
                public_key: &mut [u8],
                secret_key: &mut [u8],
            ) -> Result<ServiceOutputView> {
                let (public, secret, service) = operational.$module_keygen()?;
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
                let (produced, service) = operational.$module_sign(&key, message, context)?;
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
                let service = operational.$module_verify(&key, message, context, &produced)?;
                Ok(ServiceOutputView {
                    indicator: service.indicator(),
                    written: service.written(),
                })
            }
        }
    };
}

const DETAIL_PREHASH: u32 = 0x1305;
slhdsa_set!(
    Sha2_128s,
    slhdsa128s_keygen,
    slhdsa128s_sign,
    slhdsa128s_verify,
    pqcore_module::SlhDsaSha2_128sPublicKey,
    pqcore_module::SlhDsaSha2_128sSignature,
    32,
    64,
    7856
);
slhdsa_set!(
    Sha2_128f,
    slhdsa128f_keygen,
    slhdsa128f_sign,
    slhdsa128f_verify,
    pqcore_module::SlhDsaSha2_128fPublicKey,
    pqcore_module::SlhDsaSha2_128fSignature,
    32,
    64,
    17088
);
slhdsa_set!(
    Sha2_192s,
    slhdsa192s_keygen,
    slhdsa192s_sign,
    slhdsa192s_verify,
    pqcore_module::SlhDsaSha2_192sPublicKey,
    pqcore_module::SlhDsaSha2_192sSignature,
    48,
    96,
    16224
);
slhdsa_set!(
    Sha2_192f,
    slhdsa192f_keygen,
    slhdsa192f_sign,
    slhdsa192f_verify,
    pqcore_module::SlhDsaSha2_192fPublicKey,
    pqcore_module::SlhDsaSha2_192fSignature,
    48,
    96,
    35664
);
slhdsa_set!(
    Sha2_256s,
    slhdsa256s_keygen,
    slhdsa256s_sign,
    slhdsa256s_verify,
    pqcore_module::SlhDsaSha2_256sPublicKey,
    pqcore_module::SlhDsaSha2_256sSignature,
    64,
    128,
    29792
);
slhdsa_set!(
    Sha2_256f,
    slhdsa256f_keygen,
    slhdsa256f_sign,
    slhdsa256f_verify,
    pqcore_module::SlhDsaSha2_256fPublicKey,
    pqcore_module::SlhDsaSha2_256fSignature,
    64,
    128,
    49856
);
slhdsa_set!(
    Shake128s,
    slhdsa_shake128s_keygen,
    slhdsa_shake128s_sign,
    slhdsa_shake128s_verify,
    pqcore_module::SlhDsaShake128sPublicKey,
    pqcore_module::SlhDsaShake128sSignature,
    32,
    64,
    7856
);
slhdsa_set!(
    Shake128f,
    slhdsa_shake128f_keygen,
    slhdsa_shake128f_sign,
    slhdsa_shake128f_verify,
    pqcore_module::SlhDsaShake128fPublicKey,
    pqcore_module::SlhDsaShake128fSignature,
    32,
    64,
    17088
);
slhdsa_set!(
    Shake192s,
    slhdsa_shake192s_keygen,
    slhdsa_shake192s_sign,
    slhdsa_shake192s_verify,
    pqcore_module::SlhDsaShake192sPublicKey,
    pqcore_module::SlhDsaShake192sSignature,
    48,
    96,
    16224
);
slhdsa_set!(
    Shake192f,
    slhdsa_shake192f_keygen,
    slhdsa_shake192f_sign,
    slhdsa_shake192f_verify,
    pqcore_module::SlhDsaShake192fPublicKey,
    pqcore_module::SlhDsaShake192fSignature,
    48,
    96,
    35664
);
slhdsa_set!(
    Shake256s,
    slhdsa_shake256s_keygen,
    slhdsa_shake256s_sign,
    slhdsa_shake256s_verify,
    pqcore_module::SlhDsaShake256sPublicKey,
    pqcore_module::SlhDsaShake256sSignature,
    64,
    128,
    29792
);
slhdsa_set!(
    Shake256f,
    slhdsa_shake256f_keygen,
    slhdsa_shake256f_sign,
    slhdsa_shake256f_verify,
    pqcore_module::SlhDsaShake256fPublicKey,
    pqcore_module::SlhDsaShake256fSignature,
    64,
    128,
    49856
);

/// # Safety
///
/// Both descriptors must satisfy [`output_buffer`], must not alias, and
/// `service_out` must be valid for one write.
unsafe fn keygen<P: SlhDsaSet>(
    handle: PqcoreModule,
    public_key_out: PqcoreBuffer,
    secret_key_out: PqcoreBuffer,
    service_out: *mut PqcoreServiceOutput,
) -> PqcoreError {
    if service_out.is_null() {
        return PqcoreError::invalid_argument(DETAIL_NULL_POINTER);
    }
    // SAFETY: forwarded from the caller; exact lengths are validated here.
    let public_key = unsafe { output_buffer(public_key_out, P::PUBLIC_KEY_BYTES) };
    let public_key = match public_key {
        Ok(buffer) => buffer,
        Err(error) => return PqcoreError::from_error(error),
    };
    // SAFETY: forwarded from the caller; the buffers must not alias.
    let secret_key = unsafe { output_buffer(secret_key_out, P::SECRET_KEY_BYTES) };
    let secret_key = match secret_key {
        Ok(buffer) => buffer,
        Err(error) => return PqcoreError::from_error(error),
    };
    match with_entry(handle, |module| {
        let mut operational = module.operational()?;
        P::keygen(&mut operational, public_key, secret_key)
    }) {
        Ok(service) => {
            // SAFETY: `service_out` is non-null and valid for one write.
            unsafe { service_out.write(service.into_c()) };
            PqcoreError::OK
        }
        Err(error) => {
            zeroize_volatile(public_key);
            zeroize_volatile(secret_key);
            PqcoreError::from_error(error)
        }
    }
}

/// # Safety
///
/// Every descriptor must satisfy its buffer contract, the buffers must not
/// alias, and `service_out` must be valid for one write.
unsafe fn sign<P: SlhDsaSet>(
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
    let secret_key = unsafe { input_buffer(secret_key, P::SECRET_KEY_BYTES) };
    let secret_key = match secret_key {
        Ok(buffer) => buffer,
        Err(error) => return PqcoreError::from_error(error),
    };
    // SAFETY: forwarded from the caller.
    let message = unsafe { input_buffer_any(message) };
    let message = match message {
        Ok(buffer) => buffer,
        Err(error) => return PqcoreError::from_error(error),
    };
    // SAFETY: forwarded from the caller.
    let context = unsafe { input_buffer_any(context) };
    let context = match context {
        Ok(buffer) => buffer,
        Err(error) => return PqcoreError::from_error(error),
    };
    // SAFETY: forwarded from the caller; the output must not alias the inputs.
    let signature = unsafe { output_buffer(signature_out, P::SIGNATURE_BYTES) };
    let signature = match signature {
        Ok(buffer) => buffer,
        Err(error) => return PqcoreError::from_error(error),
    };
    match with_entry(handle, |module| {
        let mut operational = module.operational()?;
        P::sign(&mut operational, secret_key, message, context, signature)
    }) {
        Ok(service) => {
            // SAFETY: `service_out` is non-null and valid for one write.
            unsafe { service_out.write(service.into_c()) };
            PqcoreError::OK
        }
        Err(error) => {
            zeroize_volatile(signature);
            PqcoreError::from_error(error)
        }
    }
}

/// # Safety
///
/// Every descriptor must satisfy its buffer contract and `service_out` must
/// be valid for one write.
unsafe fn verify<P: SlhDsaSet>(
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
    let public_key = unsafe { input_buffer(public_key, P::PUBLIC_KEY_BYTES) };
    let public_key = match public_key {
        Ok(buffer) => buffer,
        Err(error) => return PqcoreError::from_error(error),
    };
    // SAFETY: forwarded from the caller.
    let message = unsafe { input_buffer_any(message) };
    let message = match message {
        Ok(buffer) => buffer,
        Err(error) => return PqcoreError::from_error(error),
    };
    // SAFETY: forwarded from the caller.
    let context = unsafe { input_buffer_any(context) };
    let context = match context {
        Ok(buffer) => buffer,
        Err(error) => return PqcoreError::from_error(error),
    };
    // SAFETY: forwarded from the caller.
    let signature = unsafe { input_buffer(signature, P::SIGNATURE_BYTES) };
    let signature = match signature {
        Ok(buffer) => buffer,
        Err(error) => return PqcoreError::from_error(error),
    };
    match with_entry(handle, |module| {
        let mut operational = module.operational()?;
        P::verify(&mut operational, public_key, message, context, signature)
    }) {
        Ok(service) => {
            // SAFETY: `service_out` is non-null and valid for one write.
            unsafe { service_out.write(service.into_c()) };
            PqcoreError::OK
        }
        Err(error) => PqcoreError::from_error(error),
    }
}

/// Generates a SLH-DSA-SHA2-128s key pair.
///
/// # Safety
///
/// Both descriptors must satisfy [`output_buffer`], must not alias, and
/// `service_out` must be valid for one write.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pqcore_slhdsa128s_keygen(
    handle: PqcoreModule,
    public_key_out: PqcoreBuffer,
    secret_key_out: PqcoreBuffer,
    service_out: *mut PqcoreServiceOutput,
) -> PqcoreError {
    // SAFETY: forwarded from the caller.
    unsafe { keygen::<Sha2_128s>(handle, public_key_out, secret_key_out, service_out) }
}

/// Signs with SLH-DSA-SHA2-128s.
///
/// # Safety
///
/// Every descriptor must satisfy its buffer contract, the buffers must not
/// alias, and `service_out` must be valid for one write.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pqcore_slhdsa128s_sign(
    handle: PqcoreModule,
    secret_key: PqcoreConstBuffer,
    message: PqcoreConstBuffer,
    context: PqcoreConstBuffer,
    signature_out: PqcoreBuffer,
    service_out: *mut PqcoreServiceOutput,
) -> PqcoreError {
    // SAFETY: forwarded from the caller.
    unsafe {
        sign::<Sha2_128s>(
            handle,
            secret_key,
            message,
            context,
            signature_out,
            service_out,
        )
    }
}

/// Verifies a SLH-DSA-SHA2-128s signature.
///
/// # Safety
///
/// Every descriptor must satisfy its buffer contract and `service_out` must
/// be valid for one write.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pqcore_slhdsa128s_verify(
    handle: PqcoreModule,
    public_key: PqcoreConstBuffer,
    message: PqcoreConstBuffer,
    context: PqcoreConstBuffer,
    signature: PqcoreConstBuffer,
    service_out: *mut PqcoreServiceOutput,
) -> PqcoreError {
    // SAFETY: forwarded from the caller.
    unsafe { verify::<Sha2_128s>(handle, public_key, message, context, signature, service_out) }
}

/// Generates a SLH-DSA-SHA2-128f key pair.
///
/// # Safety
///
/// Both descriptors must satisfy [`output_buffer`], must not alias, and
/// `service_out` must be valid for one write.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pqcore_slhdsa128f_keygen(
    handle: PqcoreModule,
    public_key_out: PqcoreBuffer,
    secret_key_out: PqcoreBuffer,
    service_out: *mut PqcoreServiceOutput,
) -> PqcoreError {
    // SAFETY: forwarded from the caller.
    unsafe { keygen::<Sha2_128f>(handle, public_key_out, secret_key_out, service_out) }
}

/// Signs with SLH-DSA-SHA2-128f.
///
/// # Safety
///
/// Every descriptor must satisfy its buffer contract, the buffers must not
/// alias, and `service_out` must be valid for one write.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pqcore_slhdsa128f_sign(
    handle: PqcoreModule,
    secret_key: PqcoreConstBuffer,
    message: PqcoreConstBuffer,
    context: PqcoreConstBuffer,
    signature_out: PqcoreBuffer,
    service_out: *mut PqcoreServiceOutput,
) -> PqcoreError {
    // SAFETY: forwarded from the caller.
    unsafe {
        sign::<Sha2_128f>(
            handle,
            secret_key,
            message,
            context,
            signature_out,
            service_out,
        )
    }
}

/// Verifies a SLH-DSA-SHA2-128f signature.
///
/// # Safety
///
/// Every descriptor must satisfy its buffer contract and `service_out` must
/// be valid for one write.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pqcore_slhdsa128f_verify(
    handle: PqcoreModule,
    public_key: PqcoreConstBuffer,
    message: PqcoreConstBuffer,
    context: PqcoreConstBuffer,
    signature: PqcoreConstBuffer,
    service_out: *mut PqcoreServiceOutput,
) -> PqcoreError {
    // SAFETY: forwarded from the caller.
    unsafe { verify::<Sha2_128f>(handle, public_key, message, context, signature, service_out) }
}

/// Generates a SLH-DSA-SHA2-192s key pair.
///
/// # Safety
///
/// Both descriptors must satisfy [`output_buffer`], must not alias, and
/// `service_out` must be valid for one write.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pqcore_slhdsa192s_keygen(
    handle: PqcoreModule,
    public_key_out: PqcoreBuffer,
    secret_key_out: PqcoreBuffer,
    service_out: *mut PqcoreServiceOutput,
) -> PqcoreError {
    // SAFETY: forwarded from the caller.
    unsafe { keygen::<Sha2_192s>(handle, public_key_out, secret_key_out, service_out) }
}

/// Signs with SLH-DSA-SHA2-192s.
///
/// # Safety
///
/// Every descriptor must satisfy its buffer contract, the buffers must not
/// alias, and `service_out` must be valid for one write.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pqcore_slhdsa192s_sign(
    handle: PqcoreModule,
    secret_key: PqcoreConstBuffer,
    message: PqcoreConstBuffer,
    context: PqcoreConstBuffer,
    signature_out: PqcoreBuffer,
    service_out: *mut PqcoreServiceOutput,
) -> PqcoreError {
    // SAFETY: forwarded from the caller.
    unsafe {
        sign::<Sha2_192s>(
            handle,
            secret_key,
            message,
            context,
            signature_out,
            service_out,
        )
    }
}

/// Verifies a SLH-DSA-SHA2-192s signature.
///
/// # Safety
///
/// Every descriptor must satisfy its buffer contract and `service_out` must
/// be valid for one write.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pqcore_slhdsa192s_verify(
    handle: PqcoreModule,
    public_key: PqcoreConstBuffer,
    message: PqcoreConstBuffer,
    context: PqcoreConstBuffer,
    signature: PqcoreConstBuffer,
    service_out: *mut PqcoreServiceOutput,
) -> PqcoreError {
    // SAFETY: forwarded from the caller.
    unsafe { verify::<Sha2_192s>(handle, public_key, message, context, signature, service_out) }
}

/// Generates a SLH-DSA-SHA2-192f key pair.
///
/// # Safety
///
/// Both descriptors must satisfy [`output_buffer`], must not alias, and
/// `service_out` must be valid for one write.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pqcore_slhdsa192f_keygen(
    handle: PqcoreModule,
    public_key_out: PqcoreBuffer,
    secret_key_out: PqcoreBuffer,
    service_out: *mut PqcoreServiceOutput,
) -> PqcoreError {
    // SAFETY: forwarded from the caller.
    unsafe { keygen::<Sha2_192f>(handle, public_key_out, secret_key_out, service_out) }
}

/// Signs with SLH-DSA-SHA2-192f.
///
/// # Safety
///
/// Every descriptor must satisfy its buffer contract, the buffers must not
/// alias, and `service_out` must be valid for one write.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pqcore_slhdsa192f_sign(
    handle: PqcoreModule,
    secret_key: PqcoreConstBuffer,
    message: PqcoreConstBuffer,
    context: PqcoreConstBuffer,
    signature_out: PqcoreBuffer,
    service_out: *mut PqcoreServiceOutput,
) -> PqcoreError {
    // SAFETY: forwarded from the caller.
    unsafe {
        sign::<Sha2_192f>(
            handle,
            secret_key,
            message,
            context,
            signature_out,
            service_out,
        )
    }
}

/// Verifies a SLH-DSA-SHA2-192f signature.
///
/// # Safety
///
/// Every descriptor must satisfy its buffer contract and `service_out` must
/// be valid for one write.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pqcore_slhdsa192f_verify(
    handle: PqcoreModule,
    public_key: PqcoreConstBuffer,
    message: PqcoreConstBuffer,
    context: PqcoreConstBuffer,
    signature: PqcoreConstBuffer,
    service_out: *mut PqcoreServiceOutput,
) -> PqcoreError {
    // SAFETY: forwarded from the caller.
    unsafe { verify::<Sha2_192f>(handle, public_key, message, context, signature, service_out) }
}

/// Generates a SLH-DSA-SHA2-256s key pair.
///
/// # Safety
///
/// Both descriptors must satisfy [`output_buffer`], must not alias, and
/// `service_out` must be valid for one write.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pqcore_slhdsa256s_keygen(
    handle: PqcoreModule,
    public_key_out: PqcoreBuffer,
    secret_key_out: PqcoreBuffer,
    service_out: *mut PqcoreServiceOutput,
) -> PqcoreError {
    // SAFETY: forwarded from the caller.
    unsafe { keygen::<Sha2_256s>(handle, public_key_out, secret_key_out, service_out) }
}

/// Signs with SLH-DSA-SHA2-256s.
///
/// # Safety
///
/// Every descriptor must satisfy its buffer contract, the buffers must not
/// alias, and `service_out` must be valid for one write.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pqcore_slhdsa256s_sign(
    handle: PqcoreModule,
    secret_key: PqcoreConstBuffer,
    message: PqcoreConstBuffer,
    context: PqcoreConstBuffer,
    signature_out: PqcoreBuffer,
    service_out: *mut PqcoreServiceOutput,
) -> PqcoreError {
    // SAFETY: forwarded from the caller.
    unsafe {
        sign::<Sha2_256s>(
            handle,
            secret_key,
            message,
            context,
            signature_out,
            service_out,
        )
    }
}

/// Verifies a SLH-DSA-SHA2-256s signature.
///
/// # Safety
///
/// Every descriptor must satisfy its buffer contract and `service_out` must
/// be valid for one write.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pqcore_slhdsa256s_verify(
    handle: PqcoreModule,
    public_key: PqcoreConstBuffer,
    message: PqcoreConstBuffer,
    context: PqcoreConstBuffer,
    signature: PqcoreConstBuffer,
    service_out: *mut PqcoreServiceOutput,
) -> PqcoreError {
    // SAFETY: forwarded from the caller.
    unsafe { verify::<Sha2_256s>(handle, public_key, message, context, signature, service_out) }
}

/// Generates a SLH-DSA-SHA2-256f key pair.
///
/// # Safety
///
/// Both descriptors must satisfy [`output_buffer`], must not alias, and
/// `service_out` must be valid for one write.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pqcore_slhdsa256f_keygen(
    handle: PqcoreModule,
    public_key_out: PqcoreBuffer,
    secret_key_out: PqcoreBuffer,
    service_out: *mut PqcoreServiceOutput,
) -> PqcoreError {
    // SAFETY: forwarded from the caller.
    unsafe { keygen::<Sha2_256f>(handle, public_key_out, secret_key_out, service_out) }
}

/// Signs with SLH-DSA-SHA2-256f.
///
/// # Safety
///
/// Every descriptor must satisfy its buffer contract, the buffers must not
/// alias, and `service_out` must be valid for one write.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pqcore_slhdsa256f_sign(
    handle: PqcoreModule,
    secret_key: PqcoreConstBuffer,
    message: PqcoreConstBuffer,
    context: PqcoreConstBuffer,
    signature_out: PqcoreBuffer,
    service_out: *mut PqcoreServiceOutput,
) -> PqcoreError {
    // SAFETY: forwarded from the caller.
    unsafe {
        sign::<Sha2_256f>(
            handle,
            secret_key,
            message,
            context,
            signature_out,
            service_out,
        )
    }
}

/// Verifies a SLH-DSA-SHA2-256f signature.
///
/// # Safety
///
/// Every descriptor must satisfy its buffer contract and `service_out` must
/// be valid for one write.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pqcore_slhdsa256f_verify(
    handle: PqcoreModule,
    public_key: PqcoreConstBuffer,
    message: PqcoreConstBuffer,
    context: PqcoreConstBuffer,
    signature: PqcoreConstBuffer,
    service_out: *mut PqcoreServiceOutput,
) -> PqcoreError {
    // SAFETY: forwarded from the caller.
    unsafe { verify::<Sha2_256f>(handle, public_key, message, context, signature, service_out) }
}

/// Generates a SLH-DSA-SHAKE-128s key pair.
///
/// # Safety
///
/// Both descriptors must satisfy [`output_buffer`], must not alias, and
/// `service_out` must be valid for one write.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pqcore_slhdsa_shake128s_keygen(
    handle: PqcoreModule,
    public_key_out: PqcoreBuffer,
    secret_key_out: PqcoreBuffer,
    service_out: *mut PqcoreServiceOutput,
) -> PqcoreError {
    // SAFETY: forwarded from the caller.
    unsafe { keygen::<Shake128s>(handle, public_key_out, secret_key_out, service_out) }
}

/// Signs with SLH-DSA-SHAKE-128s.
///
/// # Safety
///
/// Every descriptor must satisfy its buffer contract, the buffers must not
/// alias, and `service_out` must be valid for one write.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pqcore_slhdsa_shake128s_sign(
    handle: PqcoreModule,
    secret_key: PqcoreConstBuffer,
    message: PqcoreConstBuffer,
    context: PqcoreConstBuffer,
    signature_out: PqcoreBuffer,
    service_out: *mut PqcoreServiceOutput,
) -> PqcoreError {
    // SAFETY: forwarded from the caller.
    unsafe {
        sign::<Shake128s>(
            handle,
            secret_key,
            message,
            context,
            signature_out,
            service_out,
        )
    }
}

/// Verifies a SLH-DSA-SHAKE-128s signature.
///
/// # Safety
///
/// Every descriptor must satisfy its buffer contract and `service_out` must
/// be valid for one write.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pqcore_slhdsa_shake128s_verify(
    handle: PqcoreModule,
    public_key: PqcoreConstBuffer,
    message: PqcoreConstBuffer,
    context: PqcoreConstBuffer,
    signature: PqcoreConstBuffer,
    service_out: *mut PqcoreServiceOutput,
) -> PqcoreError {
    // SAFETY: forwarded from the caller.
    unsafe { verify::<Shake128s>(handle, public_key, message, context, signature, service_out) }
}

/// Generates a SLH-DSA-SHAKE-128f key pair.
///
/// # Safety
///
/// Both descriptors must satisfy [`output_buffer`], must not alias, and
/// `service_out` must be valid for one write.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pqcore_slhdsa_shake128f_keygen(
    handle: PqcoreModule,
    public_key_out: PqcoreBuffer,
    secret_key_out: PqcoreBuffer,
    service_out: *mut PqcoreServiceOutput,
) -> PqcoreError {
    // SAFETY: forwarded from the caller.
    unsafe { keygen::<Shake128f>(handle, public_key_out, secret_key_out, service_out) }
}

/// Signs with SLH-DSA-SHAKE-128f.
///
/// # Safety
///
/// Every descriptor must satisfy its buffer contract, the buffers must not
/// alias, and `service_out` must be valid for one write.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pqcore_slhdsa_shake128f_sign(
    handle: PqcoreModule,
    secret_key: PqcoreConstBuffer,
    message: PqcoreConstBuffer,
    context: PqcoreConstBuffer,
    signature_out: PqcoreBuffer,
    service_out: *mut PqcoreServiceOutput,
) -> PqcoreError {
    // SAFETY: forwarded from the caller.
    unsafe {
        sign::<Shake128f>(
            handle,
            secret_key,
            message,
            context,
            signature_out,
            service_out,
        )
    }
}

/// Verifies a SLH-DSA-SHAKE-128f signature.
///
/// # Safety
///
/// Every descriptor must satisfy its buffer contract and `service_out` must
/// be valid for one write.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pqcore_slhdsa_shake128f_verify(
    handle: PqcoreModule,
    public_key: PqcoreConstBuffer,
    message: PqcoreConstBuffer,
    context: PqcoreConstBuffer,
    signature: PqcoreConstBuffer,
    service_out: *mut PqcoreServiceOutput,
) -> PqcoreError {
    // SAFETY: forwarded from the caller.
    unsafe { verify::<Shake128f>(handle, public_key, message, context, signature, service_out) }
}

/// Generates a SLH-DSA-SHAKE-192s key pair.
///
/// # Safety
///
/// Both descriptors must satisfy [`output_buffer`], must not alias, and
/// `service_out` must be valid for one write.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pqcore_slhdsa_shake192s_keygen(
    handle: PqcoreModule,
    public_key_out: PqcoreBuffer,
    secret_key_out: PqcoreBuffer,
    service_out: *mut PqcoreServiceOutput,
) -> PqcoreError {
    // SAFETY: forwarded from the caller.
    unsafe { keygen::<Shake192s>(handle, public_key_out, secret_key_out, service_out) }
}

/// Signs with SLH-DSA-SHAKE-192s.
///
/// # Safety
///
/// Every descriptor must satisfy its buffer contract, the buffers must not
/// alias, and `service_out` must be valid for one write.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pqcore_slhdsa_shake192s_sign(
    handle: PqcoreModule,
    secret_key: PqcoreConstBuffer,
    message: PqcoreConstBuffer,
    context: PqcoreConstBuffer,
    signature_out: PqcoreBuffer,
    service_out: *mut PqcoreServiceOutput,
) -> PqcoreError {
    // SAFETY: forwarded from the caller.
    unsafe {
        sign::<Shake192s>(
            handle,
            secret_key,
            message,
            context,
            signature_out,
            service_out,
        )
    }
}

/// Verifies a SLH-DSA-SHAKE-192s signature.
///
/// # Safety
///
/// Every descriptor must satisfy its buffer contract and `service_out` must
/// be valid for one write.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pqcore_slhdsa_shake192s_verify(
    handle: PqcoreModule,
    public_key: PqcoreConstBuffer,
    message: PqcoreConstBuffer,
    context: PqcoreConstBuffer,
    signature: PqcoreConstBuffer,
    service_out: *mut PqcoreServiceOutput,
) -> PqcoreError {
    // SAFETY: forwarded from the caller.
    unsafe { verify::<Shake192s>(handle, public_key, message, context, signature, service_out) }
}

/// Generates a SLH-DSA-SHAKE-192f key pair.
///
/// # Safety
///
/// Both descriptors must satisfy [`output_buffer`], must not alias, and
/// `service_out` must be valid for one write.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pqcore_slhdsa_shake192f_keygen(
    handle: PqcoreModule,
    public_key_out: PqcoreBuffer,
    secret_key_out: PqcoreBuffer,
    service_out: *mut PqcoreServiceOutput,
) -> PqcoreError {
    // SAFETY: forwarded from the caller.
    unsafe { keygen::<Shake192f>(handle, public_key_out, secret_key_out, service_out) }
}

/// Signs with SLH-DSA-SHAKE-192f.
///
/// # Safety
///
/// Every descriptor must satisfy its buffer contract, the buffers must not
/// alias, and `service_out` must be valid for one write.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pqcore_slhdsa_shake192f_sign(
    handle: PqcoreModule,
    secret_key: PqcoreConstBuffer,
    message: PqcoreConstBuffer,
    context: PqcoreConstBuffer,
    signature_out: PqcoreBuffer,
    service_out: *mut PqcoreServiceOutput,
) -> PqcoreError {
    // SAFETY: forwarded from the caller.
    unsafe {
        sign::<Shake192f>(
            handle,
            secret_key,
            message,
            context,
            signature_out,
            service_out,
        )
    }
}

/// Verifies a SLH-DSA-SHAKE-192f signature.
///
/// # Safety
///
/// Every descriptor must satisfy its buffer contract and `service_out` must
/// be valid for one write.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pqcore_slhdsa_shake192f_verify(
    handle: PqcoreModule,
    public_key: PqcoreConstBuffer,
    message: PqcoreConstBuffer,
    context: PqcoreConstBuffer,
    signature: PqcoreConstBuffer,
    service_out: *mut PqcoreServiceOutput,
) -> PqcoreError {
    // SAFETY: forwarded from the caller.
    unsafe { verify::<Shake192f>(handle, public_key, message, context, signature, service_out) }
}

/// Generates a SLH-DSA-SHAKE-256s key pair.
///
/// # Safety
///
/// Both descriptors must satisfy [`output_buffer`], must not alias, and
/// `service_out` must be valid for one write.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pqcore_slhdsa_shake256s_keygen(
    handle: PqcoreModule,
    public_key_out: PqcoreBuffer,
    secret_key_out: PqcoreBuffer,
    service_out: *mut PqcoreServiceOutput,
) -> PqcoreError {
    // SAFETY: forwarded from the caller.
    unsafe { keygen::<Shake256s>(handle, public_key_out, secret_key_out, service_out) }
}

/// Signs with SLH-DSA-SHAKE-256s.
///
/// # Safety
///
/// Every descriptor must satisfy its buffer contract, the buffers must not
/// alias, and `service_out` must be valid for one write.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pqcore_slhdsa_shake256s_sign(
    handle: PqcoreModule,
    secret_key: PqcoreConstBuffer,
    message: PqcoreConstBuffer,
    context: PqcoreConstBuffer,
    signature_out: PqcoreBuffer,
    service_out: *mut PqcoreServiceOutput,
) -> PqcoreError {
    // SAFETY: forwarded from the caller.
    unsafe {
        sign::<Shake256s>(
            handle,
            secret_key,
            message,
            context,
            signature_out,
            service_out,
        )
    }
}

/// Verifies a SLH-DSA-SHAKE-256s signature.
///
/// # Safety
///
/// Every descriptor must satisfy its buffer contract and `service_out` must
/// be valid for one write.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pqcore_slhdsa_shake256s_verify(
    handle: PqcoreModule,
    public_key: PqcoreConstBuffer,
    message: PqcoreConstBuffer,
    context: PqcoreConstBuffer,
    signature: PqcoreConstBuffer,
    service_out: *mut PqcoreServiceOutput,
) -> PqcoreError {
    // SAFETY: forwarded from the caller.
    unsafe { verify::<Shake256s>(handle, public_key, message, context, signature, service_out) }
}

/// Generates a SLH-DSA-SHAKE-256f key pair.
///
/// # Safety
///
/// Both descriptors must satisfy [`output_buffer`], must not alias, and
/// `service_out` must be valid for one write.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pqcore_slhdsa_shake256f_keygen(
    handle: PqcoreModule,
    public_key_out: PqcoreBuffer,
    secret_key_out: PqcoreBuffer,
    service_out: *mut PqcoreServiceOutput,
) -> PqcoreError {
    // SAFETY: forwarded from the caller.
    unsafe { keygen::<Shake256f>(handle, public_key_out, secret_key_out, service_out) }
}

/// Signs with SLH-DSA-SHAKE-256f.
///
/// # Safety
///
/// Every descriptor must satisfy its buffer contract, the buffers must not
/// alias, and `service_out` must be valid for one write.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pqcore_slhdsa_shake256f_sign(
    handle: PqcoreModule,
    secret_key: PqcoreConstBuffer,
    message: PqcoreConstBuffer,
    context: PqcoreConstBuffer,
    signature_out: PqcoreBuffer,
    service_out: *mut PqcoreServiceOutput,
) -> PqcoreError {
    // SAFETY: forwarded from the caller.
    unsafe {
        sign::<Shake256f>(
            handle,
            secret_key,
            message,
            context,
            signature_out,
            service_out,
        )
    }
}

/// Verifies a SLH-DSA-SHAKE-256f signature.
///
/// # Safety
///
/// Every descriptor must satisfy its buffer contract and `service_out` must
/// be valid for one write.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pqcore_slhdsa_shake256f_verify(
    handle: PqcoreModule,
    public_key: PqcoreConstBuffer,
    message: PqcoreConstBuffer,
    context: PqcoreConstBuffer,
    signature: PqcoreConstBuffer,
    service_out: *mut PqcoreServiceOutput,
) -> PqcoreError {
    // SAFETY: forwarded from the caller.
    unsafe { verify::<Shake256f>(handle, public_key, message, context, signature, service_out) }
}

/// Signs a pre-hashed message with SLH-DSA-SHA2-128f.
///
/// # Safety
///
/// Every descriptor must satisfy its buffer contract, the buffers must not
/// alias, and `service_out` must be valid for one write.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pqcore_slhdsa128f_hash_sign(
    handle: PqcoreModule,
    secret_key: PqcoreConstBuffer,
    message: PqcoreConstBuffer,
    context: PqcoreConstBuffer,
    prehash_oid_last: u8,
    signature_out: PqcoreBuffer,
    service_out: *mut PqcoreServiceOutput,
) -> PqcoreError {
    if service_out.is_null() {
        return PqcoreError::invalid_argument(DETAIL_NULL_POINTER);
    }
    // SAFETY: forwarded from the caller; exact lengths are validated here.
    let secret_key = unsafe { input_buffer(secret_key, 64) };
    let secret_key = match secret_key {
        Ok(buffer) => buffer,
        Err(error) => return PqcoreError::from_error(error),
    };
    // SAFETY: forwarded from the caller.
    let message = unsafe { input_buffer_any(message) };
    let message = match message {
        Ok(buffer) => buffer,
        Err(error) => return PqcoreError::from_error(error),
    };
    // SAFETY: forwarded from the caller.
    let context = unsafe { input_buffer_any(context) };
    let context = match context {
        Ok(buffer) => buffer,
        Err(error) => return PqcoreError::from_error(error),
    };
    // SAFETY: the caller guarantees the output buffer length and no aliasing.
    let signature = unsafe { output_buffer(signature_out, 17088) };
    let signature = match signature {
        Ok(buffer) => buffer,
        Err(error) => return PqcoreError::from_error(error),
    };
    let prehash = match pqcore_module::PreHash::from_oid_last(prehash_oid_last) {
        Some(prehash) => prehash,
        None => return PqcoreError::invalid_argument(DETAIL_PREHASH),
    };
    let result = with_entry(handle, |module| {
        let mut operational = module.operational()?;
        let mut key = SecretBytes::<64>::zeroed();
        key.as_mut_secret_slice().copy_from_slice(secret_key);
        let (produced, service) =
            operational.slhdsa128f_hash_sign(&key, message, context, prehash)?;
        signature.copy_from_slice(produced.as_bytes());
        Ok(ServiceOutputView {
            indicator: service.indicator(),
            written: service.written(),
        })
    });
    match result {
        Ok(service) => {
            // SAFETY: `service_out` is non-null and valid for one write.
            unsafe { service_out.write(service.into_c()) };
            PqcoreError::OK
        }
        Err(error) => {
            zeroize_volatile(signature);
            PqcoreError::from_error(error)
        }
    }
}

/// Verifies a pre-hashed SLH-DSA-SHA2-128f signature.
///
/// # Safety
///
/// Every descriptor must satisfy its buffer contract and `service_out` must
/// be valid for one write.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pqcore_slhdsa128f_hash_verify(
    handle: PqcoreModule,
    public_key: PqcoreConstBuffer,
    message: PqcoreConstBuffer,
    context: PqcoreConstBuffer,
    prehash_oid_last: u8,
    signature: PqcoreConstBuffer,
    service_out: *mut PqcoreServiceOutput,
) -> PqcoreError {
    if service_out.is_null() {
        return PqcoreError::invalid_argument(DETAIL_NULL_POINTER);
    }
    // SAFETY: forwarded from the caller; exact lengths are validated here.
    let public_key = unsafe { input_buffer(public_key, 32) };
    let public_key = match public_key {
        Ok(buffer) => buffer,
        Err(error) => return PqcoreError::from_error(error),
    };
    // SAFETY: forwarded from the caller.
    let message = unsafe { input_buffer_any(message) };
    let message = match message {
        Ok(buffer) => buffer,
        Err(error) => return PqcoreError::from_error(error),
    };
    // SAFETY: forwarded from the caller.
    let context = unsafe { input_buffer_any(context) };
    let context = match context {
        Ok(buffer) => buffer,
        Err(error) => return PqcoreError::from_error(error),
    };
    // SAFETY: forwarded from the caller.
    let signature = unsafe { input_buffer(signature, 17088) };
    let signature = match signature {
        Ok(buffer) => buffer,
        Err(error) => return PqcoreError::from_error(error),
    };
    let prehash = match pqcore_module::PreHash::from_oid_last(prehash_oid_last) {
        Some(prehash) => prehash,
        None => return PqcoreError::invalid_argument(DETAIL_PREHASH),
    };
    let key = match pqcore_module::SlhDsaSha2_128fPublicKey::from_bytes(public_key) {
        Ok(key) => key,
        Err(error) => return PqcoreError::from_error(error),
    };
    let produced = match pqcore_module::SlhDsaSha2_128fSignature::from_bytes(signature) {
        Ok(produced) => produced,
        Err(error) => return PqcoreError::from_error(error),
    };
    match with_entry(handle, |module| {
        let mut operational = module.operational()?;
        operational.slhdsa128f_hash_verify(&key, message, context, prehash, &produced)
    }) {
        Ok(service) => {
            // SAFETY: `service_out` is non-null and valid for one write.
            unsafe {
                service_out.write(PqcoreServiceOutput {
                    indicator: service.indicator().raw(),
                    reserved: [0; 3],
                    written: service.written(),
                })
            };
            PqcoreError::OK
        }
        Err(error) => PqcoreError::from_error(error),
    }
}
