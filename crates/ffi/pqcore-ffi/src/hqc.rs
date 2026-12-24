//! HQC services over the C ABI (experimental, non-approved).

use pqcore_hqc::{
    Hqc128, Hqc128Ciphertext, Hqc128EncapsulationKey, Hqc192, Hqc192Ciphertext,
    Hqc192EncapsulationKey, Hqc256, Hqc256Ciphertext, Hqc256EncapsulationKey,
};
use pqcore_secret::{SecretBytes, zeroize_volatile};

use crate::error::{DETAIL_NULL_POINTER, PqcoreError};
use crate::ffi::{input_buffer, output_buffer};
use crate::handle::with_entry;
use crate::service::ServiceOutputView;
use crate::types::{PqcoreBuffer, PqcoreConstBuffer, PqcoreModule, PqcoreServiceOutput};

fn hqc_indicator() -> pqcore_types::ServiceIndicator {
    pqcore_types::ServiceIndicator::NonApproved
}

/// Generates an HQC-128 key pair.
///
/// # Safety
///
/// Buffer descriptors must point to valid memory of the stated lengths; `service_out` must be valid for one write.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pqcore_hqc128_keygen(
    handle: PqcoreModule,
    encapsulation_key_out: PqcoreBuffer,
    decapsulation_key_out: PqcoreBuffer,
    service_out: *mut PqcoreServiceOutput,
) -> PqcoreError {
    if service_out.is_null() {
        return PqcoreError::invalid_argument(DETAIL_NULL_POINTER);
    }
    let ek_out = match
        // SAFETY: caller-provided output descriptor, validated for exact length.
        unsafe { output_buffer(encapsulation_key_out, 2241) } { Ok(b)=>b, Err(e)=>return PqcoreError::from_error(e) };
    let dk_out = match
        // SAFETY: caller-provided output descriptor, validated for exact length.
        unsafe { output_buffer(decapsulation_key_out, 32) } { Ok(b)=>b, Err(e)=>return PqcoreError::from_error(e) };
    match with_entry(handle, |module| {
        let mut operational = module.operational()?;
        let mut seed = [0_u8; 32];
        let _ = operational.random_bytes(&mut seed)?;
        let (ek, dk) = Hqc128::keygen_derand(&seed)?;
        zeroize_volatile(&mut seed);
        ek_out.copy_from_slice(ek.as_bytes());
        dk_out.copy_from_slice(dk.as_secret_slice());
        Ok(ServiceOutputView {
            indicator: hqc_indicator(),
            written: 2273_u32,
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
            zeroize_volatile(ek_out);
            zeroize_volatile(dk_out);
            PqcoreError::from_error(error)
        }
    }
}

/// Encapsulates a shared secret with HQC-128.
///
/// # Safety
///
/// Buffer descriptors must point to valid memory of the stated lengths; `service_out` must be valid for one write.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pqcore_hqc128_encaps(
    handle: PqcoreModule,
    encapsulation_key: PqcoreConstBuffer,
    ciphertext_out: PqcoreBuffer,
    shared_secret_out: PqcoreBuffer,
    service_out: *mut PqcoreServiceOutput,
) -> PqcoreError {
    if service_out.is_null() {
        return PqcoreError::invalid_argument(DETAIL_NULL_POINTER);
    }
    let ek_in = match
        // SAFETY: caller-provided input descriptor, validated for exact length.
        unsafe { input_buffer(encapsulation_key, 2241) } { Ok(b)=>b, Err(e)=>return PqcoreError::from_error(e) };
    let ct_out = match
        // SAFETY: caller-provided output descriptor, validated for exact length.
        unsafe { output_buffer(ciphertext_out, 4433) } { Ok(b)=>b, Err(e)=>return PqcoreError::from_error(e) };
    let ss_out = match
        // SAFETY: caller-provided output descriptor, validated for exact length.
        unsafe { output_buffer(shared_secret_out, 16) } { Ok(b)=>b, Err(e)=>return PqcoreError::from_error(e) };
    match with_entry(handle, |module| {
        let mut operational = module.operational()?;
        let ek = Hqc128EncapsulationKey::from_bytes(ek_in)?;
        let mut message = [0_u8; 16];
        let mut salt = [0_u8; 16];
        let _ = operational.random_bytes(&mut message)?;
        let _ = operational.random_bytes(&mut salt)?;
        let (ct, ss) = Hqc128::encaps_derand(&ek, &message, &salt)?;
        zeroize_volatile(&mut message);
        zeroize_volatile(&mut salt);
        ct_out.copy_from_slice(ct.as_bytes());
        ss_out.copy_from_slice(ss.as_secret_slice());
        Ok(ServiceOutputView {
            indicator: hqc_indicator(),
            written: 4449_u32,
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
            zeroize_volatile(ct_out);
            zeroize_volatile(ss_out);
            PqcoreError::from_error(error)
        }
    }
}

/// Decapsulates an HQC-128 ciphertext.
///
/// # Safety
///
/// Buffer descriptors must point to valid memory of the stated lengths; `service_out` must be valid for one write.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pqcore_hqc128_decaps(
    handle: PqcoreModule,
    decapsulation_key: PqcoreConstBuffer,
    ciphertext: PqcoreConstBuffer,
    shared_secret_out: PqcoreBuffer,
    service_out: *mut PqcoreServiceOutput,
) -> PqcoreError {
    if service_out.is_null() {
        return PqcoreError::invalid_argument(DETAIL_NULL_POINTER);
    }
    let dk_in = match
        // SAFETY: caller-provided input descriptor, validated for exact length.
        unsafe { input_buffer(decapsulation_key, 32) } { Ok(b)=>b, Err(e)=>return PqcoreError::from_error(e) };
    let ct_in = match
        // SAFETY: caller-provided input descriptor, validated for exact length.
        unsafe { input_buffer(ciphertext, 4433) } { Ok(b)=>b, Err(e)=>return PqcoreError::from_error(e) };
    let ss_out = match
        // SAFETY: caller-provided output descriptor, validated for exact length.
        unsafe { output_buffer(shared_secret_out, 16) } { Ok(b)=>b, Err(e)=>return PqcoreError::from_error(e) };
    match with_entry(handle, |module| {
        let _operational = module.operational()?;
        let mut dk = SecretBytes::<32>::zeroed();
        dk.as_mut_secret_slice().copy_from_slice(dk_in);
        let ct = Hqc128Ciphertext::from_bytes(ct_in)?;
        let ss = Hqc128::decaps(&dk, &ct)?;
        ss_out.copy_from_slice(ss.as_secret_slice());
        Ok(ServiceOutputView {
            indicator: hqc_indicator(),
            written: 16_u32,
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
            zeroize_volatile(ss_out);
            PqcoreError::from_error(error)
        }
    }
}

/// Generates an HQC-192 key pair.
///
/// # Safety
///
/// Buffer descriptors must point to valid memory of the stated lengths; `service_out` must be valid for one write.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pqcore_hqc192_keygen(
    handle: PqcoreModule,
    encapsulation_key_out: PqcoreBuffer,
    decapsulation_key_out: PqcoreBuffer,
    service_out: *mut PqcoreServiceOutput,
) -> PqcoreError {
    if service_out.is_null() {
        return PqcoreError::invalid_argument(DETAIL_NULL_POINTER);
    }
    let ek_out = match
        // SAFETY: caller-provided output descriptor, validated for exact length.
        unsafe { output_buffer(encapsulation_key_out, 4514) } { Ok(b)=>b, Err(e)=>return PqcoreError::from_error(e) };
    let dk_out = match
        // SAFETY: caller-provided output descriptor, validated for exact length.
        unsafe { output_buffer(decapsulation_key_out, 32) } { Ok(b)=>b, Err(e)=>return PqcoreError::from_error(e) };
    match with_entry(handle, |module| {
        let mut operational = module.operational()?;
        let mut seed = [0_u8; 32];
        let _ = operational.random_bytes(&mut seed)?;
        let (ek, dk) = Hqc192::keygen_derand(&seed)?;
        zeroize_volatile(&mut seed);
        ek_out.copy_from_slice(ek.as_bytes());
        dk_out.copy_from_slice(dk.as_secret_slice());
        Ok(ServiceOutputView {
            indicator: hqc_indicator(),
            written: 4546_u32,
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
            zeroize_volatile(ek_out);
            zeroize_volatile(dk_out);
            PqcoreError::from_error(error)
        }
    }
}

/// Encapsulates a shared secret with HQC-192.
///
/// # Safety
///
/// Buffer descriptors must point to valid memory of the stated lengths; `service_out` must be valid for one write.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pqcore_hqc192_encaps(
    handle: PqcoreModule,
    encapsulation_key: PqcoreConstBuffer,
    ciphertext_out: PqcoreBuffer,
    shared_secret_out: PqcoreBuffer,
    service_out: *mut PqcoreServiceOutput,
) -> PqcoreError {
    if service_out.is_null() {
        return PqcoreError::invalid_argument(DETAIL_NULL_POINTER);
    }
    let ek_in = match
        // SAFETY: caller-provided input descriptor, validated for exact length.
        unsafe { input_buffer(encapsulation_key, 4514) } { Ok(b)=>b, Err(e)=>return PqcoreError::from_error(e) };
    let ct_out = match
        // SAFETY: caller-provided output descriptor, validated for exact length.
        unsafe { output_buffer(ciphertext_out, 8978) } { Ok(b)=>b, Err(e)=>return PqcoreError::from_error(e) };
    let ss_out = match
        // SAFETY: caller-provided output descriptor, validated for exact length.
        unsafe { output_buffer(shared_secret_out, 24) } { Ok(b)=>b, Err(e)=>return PqcoreError::from_error(e) };
    match with_entry(handle, |module| {
        let mut operational = module.operational()?;
        let ek = Hqc192EncapsulationKey::from_bytes(ek_in)?;
        let mut message = [0_u8; 24];
        let mut salt = [0_u8; 16];
        let _ = operational.random_bytes(&mut message)?;
        let _ = operational.random_bytes(&mut salt)?;
        let (ct, ss) = Hqc192::encaps_derand(&ek, &message, &salt)?;
        zeroize_volatile(&mut message);
        zeroize_volatile(&mut salt);
        ct_out.copy_from_slice(ct.as_bytes());
        ss_out.copy_from_slice(ss.as_secret_slice());
        Ok(ServiceOutputView {
            indicator: hqc_indicator(),
            written: 9002_u32,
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
            zeroize_volatile(ct_out);
            zeroize_volatile(ss_out);
            PqcoreError::from_error(error)
        }
    }
}

/// Decapsulates an HQC-192 ciphertext.
///
/// # Safety
///
/// Buffer descriptors must point to valid memory of the stated lengths; `service_out` must be valid for one write.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pqcore_hqc192_decaps(
    handle: PqcoreModule,
    decapsulation_key: PqcoreConstBuffer,
    ciphertext: PqcoreConstBuffer,
    shared_secret_out: PqcoreBuffer,
    service_out: *mut PqcoreServiceOutput,
) -> PqcoreError {
    if service_out.is_null() {
        return PqcoreError::invalid_argument(DETAIL_NULL_POINTER);
    }
    let dk_in = match
        // SAFETY: caller-provided input descriptor, validated for exact length.
        unsafe { input_buffer(decapsulation_key, 32) } { Ok(b)=>b, Err(e)=>return PqcoreError::from_error(e) };
    let ct_in = match
        // SAFETY: caller-provided input descriptor, validated for exact length.
        unsafe { input_buffer(ciphertext, 8978) } { Ok(b)=>b, Err(e)=>return PqcoreError::from_error(e) };
    let ss_out = match
        // SAFETY: caller-provided output descriptor, validated for exact length.
        unsafe { output_buffer(shared_secret_out, 24) } { Ok(b)=>b, Err(e)=>return PqcoreError::from_error(e) };
    match with_entry(handle, |module| {
        let _operational = module.operational()?;
        let mut dk = SecretBytes::<32>::zeroed();
        dk.as_mut_secret_slice().copy_from_slice(dk_in);
        let ct = Hqc192Ciphertext::from_bytes(ct_in)?;
        let ss = Hqc192::decaps(&dk, &ct)?;
        ss_out.copy_from_slice(ss.as_secret_slice());
        Ok(ServiceOutputView {
            indicator: hqc_indicator(),
            written: 24_u32,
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
            zeroize_volatile(ss_out);
            PqcoreError::from_error(error)
        }
    }
}

/// Generates an HQC-256 key pair.
///
/// # Safety
///
/// Buffer descriptors must point to valid memory of the stated lengths; `service_out` must be valid for one write.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pqcore_hqc256_keygen(
    handle: PqcoreModule,
    encapsulation_key_out: PqcoreBuffer,
    decapsulation_key_out: PqcoreBuffer,
    service_out: *mut PqcoreServiceOutput,
) -> PqcoreError {
    if service_out.is_null() {
        return PqcoreError::invalid_argument(DETAIL_NULL_POINTER);
    }
    let ek_out = match
        // SAFETY: caller-provided output descriptor, validated for exact length.
        unsafe { output_buffer(encapsulation_key_out, 7237) } { Ok(b)=>b, Err(e)=>return PqcoreError::from_error(e) };
    let dk_out = match
        // SAFETY: caller-provided output descriptor, validated for exact length.
        unsafe { output_buffer(decapsulation_key_out, 32) } { Ok(b)=>b, Err(e)=>return PqcoreError::from_error(e) };
    match with_entry(handle, |module| {
        let mut operational = module.operational()?;
        let mut seed = [0_u8; 32];
        let _ = operational.random_bytes(&mut seed)?;
        let (ek, dk) = Hqc256::keygen_derand(&seed)?;
        zeroize_volatile(&mut seed);
        ek_out.copy_from_slice(ek.as_bytes());
        dk_out.copy_from_slice(dk.as_secret_slice());
        Ok(ServiceOutputView {
            indicator: hqc_indicator(),
            written: 7269_u32,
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
            zeroize_volatile(ek_out);
            zeroize_volatile(dk_out);
            PqcoreError::from_error(error)
        }
    }
}

/// Encapsulates a shared secret with HQC-256.
///
/// # Safety
///
/// Buffer descriptors must point to valid memory of the stated lengths; `service_out` must be valid for one write.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pqcore_hqc256_encaps(
    handle: PqcoreModule,
    encapsulation_key: PqcoreConstBuffer,
    ciphertext_out: PqcoreBuffer,
    shared_secret_out: PqcoreBuffer,
    service_out: *mut PqcoreServiceOutput,
) -> PqcoreError {
    if service_out.is_null() {
        return PqcoreError::invalid_argument(DETAIL_NULL_POINTER);
    }
    let ek_in = match
        // SAFETY: caller-provided input descriptor, validated for exact length.
        unsafe { input_buffer(encapsulation_key, 7237) } { Ok(b)=>b, Err(e)=>return PqcoreError::from_error(e) };
    let ct_out = match
        // SAFETY: caller-provided output descriptor, validated for exact length.
        unsafe { output_buffer(ciphertext_out, 14421) } { Ok(b)=>b, Err(e)=>return PqcoreError::from_error(e) };
    let ss_out = match
        // SAFETY: caller-provided output descriptor, validated for exact length.
        unsafe { output_buffer(shared_secret_out, 32) } { Ok(b)=>b, Err(e)=>return PqcoreError::from_error(e) };
    match with_entry(handle, |module| {
        let mut operational = module.operational()?;
        let ek = Hqc256EncapsulationKey::from_bytes(ek_in)?;
        let mut message = [0_u8; 32];
        let mut salt = [0_u8; 16];
        let _ = operational.random_bytes(&mut message)?;
        let _ = operational.random_bytes(&mut salt)?;
        let (ct, ss) = Hqc256::encaps_derand(&ek, &message, &salt)?;
        zeroize_volatile(&mut message);
        zeroize_volatile(&mut salt);
        ct_out.copy_from_slice(ct.as_bytes());
        ss_out.copy_from_slice(ss.as_secret_slice());
        Ok(ServiceOutputView {
            indicator: hqc_indicator(),
            written: 14453_u32,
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
            zeroize_volatile(ct_out);
            zeroize_volatile(ss_out);
            PqcoreError::from_error(error)
        }
    }
}

/// Decapsulates an HQC-256 ciphertext.
///
/// # Safety
///
/// Buffer descriptors must point to valid memory of the stated lengths; `service_out` must be valid for one write.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pqcore_hqc256_decaps(
    handle: PqcoreModule,
    decapsulation_key: PqcoreConstBuffer,
    ciphertext: PqcoreConstBuffer,
    shared_secret_out: PqcoreBuffer,
    service_out: *mut PqcoreServiceOutput,
) -> PqcoreError {
    if service_out.is_null() {
        return PqcoreError::invalid_argument(DETAIL_NULL_POINTER);
    }
    let dk_in = match
        // SAFETY: caller-provided input descriptor, validated for exact length.
        unsafe { input_buffer(decapsulation_key, 32) } { Ok(b)=>b, Err(e)=>return PqcoreError::from_error(e) };
    let ct_in = match
        // SAFETY: caller-provided input descriptor, validated for exact length.
        unsafe { input_buffer(ciphertext, 14421) } { Ok(b)=>b, Err(e)=>return PqcoreError::from_error(e) };
    let ss_out = match
        // SAFETY: caller-provided output descriptor, validated for exact length.
        unsafe { output_buffer(shared_secret_out, 32) } { Ok(b)=>b, Err(e)=>return PqcoreError::from_error(e) };
    match with_entry(handle, |module| {
        let _operational = module.operational()?;
        let mut dk = SecretBytes::<32>::zeroed();
        dk.as_mut_secret_slice().copy_from_slice(dk_in);
        let ct = Hqc256Ciphertext::from_bytes(ct_in)?;
        let ss = Hqc256::decaps(&dk, &ct)?;
        ss_out.copy_from_slice(ss.as_secret_slice());
        Ok(ServiceOutputView {
            indicator: hqc_indicator(),
            written: 32_u32,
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
            zeroize_volatile(ss_out);
            PqcoreError::from_error(error)
        }
    }
}
