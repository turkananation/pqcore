//! FN-DSA services over the C ABI (experimental, non-approved).

use pqcore_fndsa::{
    FnDsa512, FnDsa512PublicKey, FnDsa512Signature, FnDsa1024, FnDsa1024PublicKey,
    FnDsa1024Signature,
};
use pqcore_secret::{SecretBytes, zeroize_volatile};

use crate::error::{DETAIL_NULL_POINTER, PqcoreError};
use crate::ffi::{input_buffer, input_buffer_any, output_buffer};
use crate::handle::with_entry;
use crate::service::ServiceOutputView;
use crate::types::{PqcoreBuffer, PqcoreConstBuffer, PqcoreModule, PqcoreServiceOutput};

fn indicator() -> pqcore_types::ServiceIndicator {
    pqcore_types::ServiceIndicator::NonApproved
}

/// Generates an FN-DSA-512 key pair.
///
/// # Safety
///
/// Buffer descriptors must point to valid memory of the stated lengths; `service_out` must be valid for one write.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pqcore_fndsa512_keygen(
    handle: PqcoreModule,
    public_key_out: PqcoreBuffer,
    secret_key_out: PqcoreBuffer,
    service_out: *mut PqcoreServiceOutput,
) -> PqcoreError {
    if service_out.is_null() {
        return PqcoreError::invalid_argument(DETAIL_NULL_POINTER);
    }
    let pk_out = match
        // SAFETY: caller-provided output descriptor, validated for exact length.
        unsafe { output_buffer(public_key_out, 897) } { Ok(b)=>b, Err(e)=>return PqcoreError::from_error(e) };
    let sk_out = match
        // SAFETY: caller-provided output descriptor, validated for exact length.
        unsafe { output_buffer(secret_key_out, 1281) } { Ok(b)=>b, Err(e)=>return PqcoreError::from_error(e) };
    match with_entry(handle, |module| {
        let mut operational = module.operational()?;
        let mut seed = [0_u8; 48];
        let _ = operational.random_bytes(&mut seed)?;
        let (pk, sk) = FnDsa512::keygen_derand(&seed)?;
        zeroize_volatile(&mut seed);
        pk_out.copy_from_slice(pk.as_bytes());
        sk_out.copy_from_slice(sk.as_secret_slice());
        Ok(ServiceOutputView {
            indicator: indicator(),
            written: 2178_u32,
        })
    }) {
        Ok(service) => {
            // SAFETY: service_out is non-null and valid for one write.
            unsafe {
                service_out.write(service.into_c());
            }
            PqcoreError::OK
        }
        Err(error) => {
            zeroize_volatile(pk_out);
            zeroize_volatile(sk_out);
            PqcoreError::from_error(error)
        }
    }
}

/// Signs a message with FN-DSA-512.
///
/// # Safety
///
/// Buffer descriptors must point to valid memory of the stated lengths; `service_out` must be valid for one write.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pqcore_fndsa512_sign(
    handle: PqcoreModule,
    secret_key: PqcoreConstBuffer,
    message: PqcoreConstBuffer,
    signature_out: PqcoreBuffer,
    service_out: *mut PqcoreServiceOutput,
) -> PqcoreError {
    if service_out.is_null() {
        return PqcoreError::invalid_argument(DETAIL_NULL_POINTER);
    }
    let sk_in = match
        // SAFETY: caller-provided input descriptor, validated for exact length.
        unsafe { input_buffer(secret_key, 1281) } { Ok(b)=>b, Err(e)=>return PqcoreError::from_error(e) };
    let msg = match
        // SAFETY: caller-provided input descriptor.
        unsafe { input_buffer_any(message) } { Ok(b)=>b, Err(e)=>return PqcoreError::from_error(e) };
    let sig_out = match
        // SAFETY: caller-provided output descriptor, validated for exact length.
        unsafe { output_buffer(signature_out, 666) } { Ok(b)=>b, Err(e)=>return PqcoreError::from_error(e) };
    match with_entry(handle, |module| {
        let mut operational = module.operational()?;
        let mut sk = SecretBytes::<1281>::zeroed();
        sk.as_mut_secret_slice().copy_from_slice(sk_in);
        let mut nonce = [0_u8; 40];
        let _ = operational.random_bytes(&mut nonce)?;
        let mut sig = FnDsa512Signature::from_bytes(&[0_u8; 666])?;
        FnDsa512::sign(&sk, msg, &nonce, &mut sig)?;
        zeroize_volatile(&mut nonce);
        sig_out.copy_from_slice(sig.as_bytes());
        Ok(ServiceOutputView {
            indicator: indicator(),
            written: 666_u32,
        })
    }) {
        Ok(service) => {
            // SAFETY: service_out is non-null and valid for one write.
            unsafe {
                service_out.write(service.into_c());
            }
            PqcoreError::OK
        }
        Err(error) => {
            zeroize_volatile(sig_out);
            PqcoreError::from_error(error)
        }
    }
}

/// Verifies an FN-DSA-512 signature.
///
/// # Safety
///
/// Buffer descriptors must point to valid memory of the stated lengths; `service_out` must be valid for one write.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pqcore_fndsa512_verify(
    handle: PqcoreModule,
    public_key: PqcoreConstBuffer,
    message: PqcoreConstBuffer,
    signature: PqcoreConstBuffer,
    service_out: *mut PqcoreServiceOutput,
) -> PqcoreError {
    if service_out.is_null() {
        return PqcoreError::invalid_argument(DETAIL_NULL_POINTER);
    }
    let pk_in = match
        // SAFETY: caller-provided input descriptor, validated for exact length.
        unsafe { input_buffer(public_key, 897) } { Ok(b)=>b, Err(e)=>return PqcoreError::from_error(e) };
    let msg = match
        // SAFETY: caller-provided input descriptor.
        unsafe { input_buffer_any(message) } { Ok(b)=>b, Err(e)=>return PqcoreError::from_error(e) };
    let sig_in = match
        // SAFETY: caller-provided input descriptor, validated for exact length.
        unsafe { input_buffer(signature, 666) } { Ok(b)=>b, Err(e)=>return PqcoreError::from_error(e) };
    match with_entry(handle, |module| {
        let _operational = module.operational()?;
        let pk = FnDsa512PublicKey::from_bytes(pk_in)?;
        let sig = FnDsa512Signature::from_bytes(sig_in)?;
        FnDsa512::verify(&pk, msg, &sig)?;
        Ok(ServiceOutputView {
            indicator: indicator(),
            written: 0_u32,
        })
    }) {
        Ok(service) => {
            // SAFETY: service_out is non-null and valid for one write.
            unsafe {
                service_out.write(service.into_c());
            }
            PqcoreError::OK
        }
        Err(error) => PqcoreError::from_error(error),
    }
}

/// Generates an FN-DSA-1024 key pair.
///
/// # Safety
///
/// Buffer descriptors must point to valid memory of the stated lengths; `service_out` must be valid for one write.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pqcore_fndsa1024_keygen(
    handle: PqcoreModule,
    public_key_out: PqcoreBuffer,
    secret_key_out: PqcoreBuffer,
    service_out: *mut PqcoreServiceOutput,
) -> PqcoreError {
    if service_out.is_null() {
        return PqcoreError::invalid_argument(DETAIL_NULL_POINTER);
    }
    let pk_out = match
        // SAFETY: caller-provided output descriptor, validated for exact length.
        unsafe { output_buffer(public_key_out, 1793) } { Ok(b)=>b, Err(e)=>return PqcoreError::from_error(e) };
    let sk_out = match
        // SAFETY: caller-provided output descriptor, validated for exact length.
        unsafe { output_buffer(secret_key_out, 2305) } { Ok(b)=>b, Err(e)=>return PqcoreError::from_error(e) };
    match with_entry(handle, |module| {
        let mut operational = module.operational()?;
        let mut seed = [0_u8; 48];
        let _ = operational.random_bytes(&mut seed)?;
        let (pk, sk) = FnDsa1024::keygen_derand(&seed)?;
        zeroize_volatile(&mut seed);
        pk_out.copy_from_slice(pk.as_bytes());
        sk_out.copy_from_slice(sk.as_secret_slice());
        Ok(ServiceOutputView {
            indicator: indicator(),
            written: 4098_u32,
        })
    }) {
        Ok(service) => {
            // SAFETY: service_out is non-null and valid for one write.
            unsafe {
                service_out.write(service.into_c());
            }
            PqcoreError::OK
        }
        Err(error) => {
            zeroize_volatile(pk_out);
            zeroize_volatile(sk_out);
            PqcoreError::from_error(error)
        }
    }
}

/// Signs a message with FN-DSA-1024.
///
/// # Safety
///
/// Buffer descriptors must point to valid memory of the stated lengths; `service_out` must be valid for one write.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pqcore_fndsa1024_sign(
    handle: PqcoreModule,
    secret_key: PqcoreConstBuffer,
    message: PqcoreConstBuffer,
    signature_out: PqcoreBuffer,
    service_out: *mut PqcoreServiceOutput,
) -> PqcoreError {
    if service_out.is_null() {
        return PqcoreError::invalid_argument(DETAIL_NULL_POINTER);
    }
    let sk_in = match
        // SAFETY: caller-provided input descriptor, validated for exact length.
        unsafe { input_buffer(secret_key, 2305) } { Ok(b)=>b, Err(e)=>return PqcoreError::from_error(e) };
    let msg = match
        // SAFETY: caller-provided input descriptor.
        unsafe { input_buffer_any(message) } { Ok(b)=>b, Err(e)=>return PqcoreError::from_error(e) };
    let sig_out = match
        // SAFETY: caller-provided output descriptor, validated for exact length.
        unsafe { output_buffer(signature_out, 1280) } { Ok(b)=>b, Err(e)=>return PqcoreError::from_error(e) };
    match with_entry(handle, |module| {
        let mut operational = module.operational()?;
        let mut sk = SecretBytes::<2305>::zeroed();
        sk.as_mut_secret_slice().copy_from_slice(sk_in);
        let mut nonce = [0_u8; 40];
        let _ = operational.random_bytes(&mut nonce)?;
        let mut sig = FnDsa1024Signature::from_bytes(&[0_u8; 1280])?;
        FnDsa1024::sign(&sk, msg, &nonce, &mut sig)?;
        zeroize_volatile(&mut nonce);
        sig_out.copy_from_slice(sig.as_bytes());
        Ok(ServiceOutputView {
            indicator: indicator(),
            written: 1280_u32,
        })
    }) {
        Ok(service) => {
            // SAFETY: service_out is non-null and valid for one write.
            unsafe {
                service_out.write(service.into_c());
            }
            PqcoreError::OK
        }
        Err(error) => {
            zeroize_volatile(sig_out);
            PqcoreError::from_error(error)
        }
    }
}

/// Verifies an FN-DSA-1024 signature.
///
/// # Safety
///
/// Buffer descriptors must point to valid memory of the stated lengths; `service_out` must be valid for one write.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pqcore_fndsa1024_verify(
    handle: PqcoreModule,
    public_key: PqcoreConstBuffer,
    message: PqcoreConstBuffer,
    signature: PqcoreConstBuffer,
    service_out: *mut PqcoreServiceOutput,
) -> PqcoreError {
    if service_out.is_null() {
        return PqcoreError::invalid_argument(DETAIL_NULL_POINTER);
    }
    let pk_in = match
        // SAFETY: caller-provided input descriptor, validated for exact length.
        unsafe { input_buffer(public_key, 1793) } { Ok(b)=>b, Err(e)=>return PqcoreError::from_error(e) };
    let msg = match
        // SAFETY: caller-provided input descriptor.
        unsafe { input_buffer_any(message) } { Ok(b)=>b, Err(e)=>return PqcoreError::from_error(e) };
    let sig_in = match
        // SAFETY: caller-provided input descriptor, validated for exact length.
        unsafe { input_buffer(signature, 1280) } { Ok(b)=>b, Err(e)=>return PqcoreError::from_error(e) };
    match with_entry(handle, |module| {
        let _operational = module.operational()?;
        let pk = FnDsa1024PublicKey::from_bytes(pk_in)?;
        let sig = FnDsa1024Signature::from_bytes(sig_in)?;
        FnDsa1024::verify(&pk, msg, &sig)?;
        Ok(ServiceOutputView {
            indicator: indicator(),
            written: 0_u32,
        })
    }) {
        Ok(service) => {
            // SAFETY: service_out is non-null and valid for one write.
            unsafe {
                service_out.write(service.into_c());
            }
            PqcoreError::OK
        }
        Err(error) => PqcoreError::from_error(error),
    }
}
