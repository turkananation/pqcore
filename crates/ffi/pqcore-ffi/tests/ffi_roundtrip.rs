//! C ABI roundtrip tests for the module boundary.

use pqcore_ffi::error::{
    PQCORE_INTEGRITY_FAILED, PQCORE_INVALID_ARGUMENT, PQCORE_NOT_INITIALIZED, PqcoreError,
};
use pqcore_ffi::ffi::{
    pqcore_abi_version, pqcore_module_create, pqcore_module_declare_entropy_source,
    pqcore_module_destroy, pqcore_module_finalize, pqcore_module_instantiate_drbg,
    pqcore_module_integrity_check, pqcore_module_integrity_check_embedded,
    pqcore_module_last_error, pqcore_module_random_bytes, pqcore_module_self_test,
    pqcore_module_sha256, pqcore_module_state, pqcore_module_zeroize,
};
use pqcore_ffi::mldsa::{pqcore_mldsa44_keygen, pqcore_mldsa44_sign, pqcore_mldsa44_verify};
use pqcore_ffi::mlkem::{pqcore_mlkem768_decaps, pqcore_mlkem768_encaps, pqcore_mlkem768_keygen};
use pqcore_ffi::slhdsa::{
    pqcore_slhdsa_shake128s_keygen, pqcore_slhdsa_shake128s_sign, pqcore_slhdsa_shake128s_verify,
    pqcore_slhdsa128f_keygen, pqcore_slhdsa128f_sign, pqcore_slhdsa128f_verify,
};
use pqcore_ffi::types::{
    PQCORE_ABI_VERSION, PQCORE_ENTROPY_CLASS_OS_CSPRNG, PQCORE_ENTROPY_CLASS_TEST_MOCK,
    PQCORE_STATE_ERROR, PQCORE_STATE_UNINITIALIZED, PqcoreBuffer, PqcoreConstBuffer, PqcoreModule,
    PqcoreServiceOutput,
};

const IMAGE: &[u8] = b"pqcore-ffi-image";

fn nibble(byte: u8) -> u8 {
    match byte {
        b'0'..=b'9' => byte.wrapping_sub(b'0'),
        b'a'..=b'f' => byte.wrapping_sub(b'a').wrapping_add(10),
        _ => 0,
    }
}

fn expected_digest() -> [u8; 32] {
    let text = "b83070ee715ffe92126d632a94902a87d77d9cb4b6a160f17e183866717ee72e";
    let mut out = [0_u8; 32];
    for (slot, pair) in out.iter_mut().zip(text.as_bytes().chunks(2)) {
        if let [high, low] = pair {
            *slot = nibble(*high).wrapping_shl(4) | nibble(*low);
        }
    }
    out
}

fn create() -> PqcoreModule {
    let mut handle = 0;
    // SAFETY: `handle` is a live stack value valid for one write.
    let error = unsafe { pqcore_module_create(&mut handle) };
    assert!(error.is_ok());
    handle
}

fn image_length() -> u32 {
    u32::try_from(IMAGE.len()).unwrap_or_default()
}

fn service() -> PqcoreServiceOutput {
    PqcoreServiceOutput {
        indicator: 9,
        reserved: [9; 3],
        written: 0,
    }
}

fn const_buffer(bytes: &[u8]) -> PqcoreConstBuffer {
    PqcoreConstBuffer {
        data: bytes.as_ptr(),
        len: u32::try_from(bytes.len()).unwrap_or(u32::MAX),
        reserved: 0,
    }
}

fn output_buffer(bytes: &mut [u8]) -> PqcoreBuffer {
    PqcoreBuffer {
        data: bytes.as_mut_ptr(),
        len: u32::try_from(bytes.len()).unwrap_or(u32::MAX),
        reserved: 0,
    }
}

fn initialized() -> PqcoreModule {
    let handle = create();
    let expected = expected_digest();
    // SAFETY: the image is live for its length and `expected` is 32 bytes.
    let error = unsafe {
        pqcore_module_integrity_check(handle, IMAGE.as_ptr(), image_length(), expected.as_ptr())
    };
    assert!(error.is_ok());
    assert!(pqcore_module_self_test(handle).is_ok());
    let mut seed = [0_u8; 48];
    for (index, slot) in seed.iter_mut().enumerate() {
        *slot = u8::try_from(index).unwrap_or_default();
    }
    // SAFETY: `seed` is live for 48 bytes.
    assert!(unsafe { pqcore_module_instantiate_drbg(handle, seed.as_ptr(), 48) }.is_ok());
    assert!(
        pqcore_module_declare_entropy_source(handle, PQCORE_ENTROPY_CLASS_OS_CSPRNG, 256).is_ok()
    );
    assert!(pqcore_module_finalize(handle).is_ok());
    handle
}

// REQ: PQC-PORT-007
#[test]
fn abi_version_matches_the_header_contract() {
    assert_eq!(pqcore_abi_version(), PQCORE_ABI_VERSION);
}

// REQ: PQC-PORT-007
#[test]
fn module_initializes_and_serves() {
    let handle = create();
    let mut state = 0xFF;
    // SAFETY: `state` is a live stack value valid for one write.
    assert!(unsafe { pqcore_module_state(handle, &mut state) }.is_ok());
    assert_eq!(state, PQCORE_STATE_UNINITIALIZED);

    let expected = expected_digest();
    // SAFETY: the image is live for its length and `expected` is 32 bytes.
    let error = unsafe {
        pqcore_module_integrity_check(handle, IMAGE.as_ptr(), image_length(), expected.as_ptr())
    };
    assert!(error.is_ok());
    assert!(pqcore_module_self_test(handle).is_ok());

    let mut seed = [0_u8; 48];
    for (index, slot) in seed.iter_mut().enumerate() {
        *slot = u8::try_from(index).unwrap_or_default();
    }
    // SAFETY: `seed` is live for 48 bytes.
    assert!(unsafe { pqcore_module_instantiate_drbg(handle, seed.as_ptr(), 48) }.is_ok());
    assert!(pqcore_module_finalize(handle).is_ok());

    let mut digest = [0_u8; 32];
    let mut output = service();
    // SAFETY: all pointers reference live stack values.
    let error = unsafe {
        pqcore_module_sha256(handle, b"abc".as_ptr(), 3, digest.as_mut_ptr(), &mut output)
    };
    assert!(error.is_ok());
    assert_eq!(output.written, 32);
    assert_eq!(output.indicator, 1, "no registry row is approved yet");
    assert_eq!(
        digest,
        [
            0xBA, 0x78, 0x16, 0xBF, 0x8F, 0x01, 0xCF, 0xEA, 0x41, 0x41, 0x40, 0xDE, 0x5D, 0xAE,
            0x22, 0x23, 0xB0, 0x03, 0x61, 0xA3, 0x96, 0x17, 0x7A, 0x9C, 0xB4, 0x10, 0xFF, 0x61,
            0xF2, 0x00, 0x15, 0xAD,
        ]
    );

    let mut random = [0_u8; 32];
    let mut output = service();
    // SAFETY: all pointers reference live stack values.
    let error = unsafe { pqcore_module_random_bytes(handle, random.as_mut_ptr(), 32, &mut output) };
    assert!(error.is_ok());
    assert_eq!(output.written, 32);
    assert!(random.iter().any(|byte| *byte != 0));

    assert!(pqcore_module_zeroize(handle).is_ok());
    let mut output = service();
    // SAFETY: all pointers reference live stack values.
    let error = unsafe { pqcore_module_random_bytes(handle, random.as_mut_ptr(), 32, &mut output) };
    assert!(
        !error.is_ok(),
        "zeroized DRBG must require re-instantiation"
    );

    assert!(pqcore_module_destroy(handle).is_ok());
    assert_eq!(pqcore_module_destroy(handle).code, PQCORE_INVALID_ARGUMENT);
    let replacement = create();
    assert_ne!(replacement, handle, "generation must change on slot reuse");
    assert!(pqcore_module_destroy(replacement).is_ok());
}

// REQ: PQC-FIPS-003
#[test]
fn embedded_integrity_check_fails_closed_without_a_provisioned_digest() {
    let handle = create();
    let error = pqcore_module_integrity_check_embedded(handle);
    assert_eq!(
        error.code, PQCORE_NOT_INITIALIZED,
        "an unprovisioned embedded digest must never pass"
    );

    // The module was not latched by the fail-closed path; a provisioned region
    // can still run the integrity test.
    let expected = expected_digest();
    // SAFETY: the image is live for its length and `expected` is 32 bytes.
    let error = unsafe {
        pqcore_module_integrity_check(handle, IMAGE.as_ptr(), image_length(), expected.as_ptr())
    };
    assert!(error.is_ok());
    assert!(pqcore_module_destroy(handle).is_ok());
}

// REQ: PQC-PORT-007
#[test]
fn wrong_integrity_digest_latches_the_error_state() {
    let handle = create();
    let wrong = [0_u8; 32];
    // SAFETY: the image is live for its length and `wrong` is 32 bytes.
    let error = unsafe {
        pqcore_module_integrity_check(handle, IMAGE.as_ptr(), image_length(), wrong.as_ptr())
    };
    assert_eq!(error.code, PQCORE_INTEGRITY_FAILED);

    let mut state = 0xFF;
    // SAFETY: `state` is a live stack value valid for one write.
    assert!(unsafe { pqcore_module_state(handle, &mut state) }.is_ok());
    assert_eq!(state, PQCORE_STATE_ERROR);

    let mut latched = PqcoreError { code: 0, detail: 0 };
    // SAFETY: `latched` is a live stack value valid for one write.
    assert!(unsafe { pqcore_module_last_error(handle, &mut latched) }.is_ok());
    assert_eq!(latched.code, PQCORE_INTEGRITY_FAILED);
    assert!(pqcore_module_destroy(handle).is_ok());
}

// REQ: PQC-PORT-007
#[test]
fn null_pointers_are_rejected_without_dereferencing() {
    // SAFETY: null is explicitly part of the tested contract.
    let error = unsafe { pqcore_module_create(core::ptr::null_mut()) };
    assert_eq!(error.code, PQCORE_INVALID_ARGUMENT);

    let handle = create();
    // SAFETY: null is explicitly part of the tested contract.
    let error = unsafe {
        pqcore_module_integrity_check(handle, IMAGE.as_ptr(), image_length(), core::ptr::null())
    };
    assert_eq!(error.code, PQCORE_INVALID_ARGUMENT);

    let mut output = service();
    // SAFETY: null is explicitly part of the tested contract.
    let error = unsafe {
        pqcore_module_sha256(
            handle,
            b"abc".as_ptr(),
            3,
            core::ptr::null_mut(),
            &mut output,
        )
    };
    assert_eq!(error.code, PQCORE_INVALID_ARGUMENT);
    assert!(pqcore_module_destroy(handle).is_ok());
}

// REQ: PQC-PORT-007
#[test]
fn zero_handle_is_rejected() {
    assert_eq!(
        pqcore_module_destroy(0),
        PqcoreError {
            code: PQCORE_INVALID_ARGUMENT,
            detail: 0x1101,
        }
    );
}

// REQ: PQC-ALG-001
#[test]
fn mlkem_768_services_roundtrip_through_the_c_abi() {
    let handle = initialized();
    let mut encapsulation_key = [0_u8; 1184];
    let mut decapsulation_key = [0_u8; 2400];
    let mut output = service();
    // SAFETY: every descriptor references a live stack buffer of its length.
    let error = unsafe {
        pqcore_mlkem768_keygen(
            handle,
            output_buffer(&mut encapsulation_key),
            output_buffer(&mut decapsulation_key),
            &mut output,
        )
    };
    assert!(error.is_ok());
    assert_eq!(output.written, 3584);
    assert_eq!(output.indicator, 1, "no registry row is approved yet");

    let mut ciphertext = [0_u8; 1088];
    let mut shared = [0_u8; 32];
    let mut output = service();
    // SAFETY: every descriptor references a live stack buffer of its length.
    let error = unsafe {
        pqcore_mlkem768_encaps(
            handle,
            const_buffer(&encapsulation_key),
            output_buffer(&mut ciphertext),
            output_buffer(&mut shared),
            &mut output,
        )
    };
    assert!(error.is_ok());
    assert_eq!(output.written, 1120);

    let mut recovered = [0_u8; 32];
    let mut output = service();
    // SAFETY: every descriptor references a live stack buffer of its length.
    let error = unsafe {
        pqcore_mlkem768_decaps(
            handle,
            const_buffer(&decapsulation_key),
            const_buffer(&ciphertext),
            output_buffer(&mut recovered),
            &mut output,
        )
    };
    assert!(error.is_ok());
    assert_eq!(output.written, 32);
    assert_eq!(recovered, shared);

    decapsulation_key.fill(0);
    shared.fill(0);
    recovered.fill(0);
    assert!(pqcore_module_destroy(handle).is_ok());
}

// REQ: PQC-ALG-002
#[test]
fn mldsa_44_services_roundtrip_through_the_c_abi() {
    let handle = initialized();
    let mut public_key = [0_u8; 1312];
    let mut secret_key = [0_u8; 2560];
    let mut output = service();
    // SAFETY: every descriptor references a live stack buffer of its length.
    let error = unsafe {
        pqcore_mldsa44_keygen(
            handle,
            output_buffer(&mut public_key),
            output_buffer(&mut secret_key),
            &mut output,
        )
    };
    assert!(error.is_ok());
    assert_eq!(output.written, 3872);

    let mut signature = [0_u8; 2420];
    let mut output = service();
    // SAFETY: every descriptor references a live stack buffer of its length.
    let error = unsafe {
        pqcore_mldsa44_sign(
            handle,
            const_buffer(&secret_key),
            const_buffer(b"ffi message"),
            const_buffer(b"ctx"),
            output_buffer(&mut signature),
            &mut output,
        )
    };
    assert!(error.is_ok());
    assert_eq!(output.written, 2420);

    let mut output = service();
    // SAFETY: every descriptor references a live stack buffer of its length.
    let error = unsafe {
        pqcore_mldsa44_verify(
            handle,
            const_buffer(&public_key),
            const_buffer(b"ffi message"),
            const_buffer(b"ctx"),
            const_buffer(&signature),
            &mut output,
        )
    };
    assert!(error.is_ok());
    assert_eq!(output.written, 0);

    let mut output = service();
    // SAFETY: every descriptor references a live stack buffer of its length.
    let error = unsafe {
        pqcore_mldsa44_verify(
            handle,
            const_buffer(&public_key),
            const_buffer(b"tampered"),
            const_buffer(b"ctx"),
            const_buffer(&signature),
            &mut output,
        )
    };
    assert_eq!(error.code, pqcore_ffi::PQCORE_AUTHENTICATION_FAILED);

    secret_key.fill(0);
    assert!(pqcore_module_destroy(handle).is_ok());
}

// REQ: PQC-ALG-003
#[test]
fn slhdsa_128f_services_roundtrip_through_the_c_abi() {
    let handle = initialized();
    let mut public_key = [0_u8; 32];
    let mut secret_key = [0_u8; 64];
    let mut output = service();
    // SAFETY: every descriptor references a live stack buffer of its length.
    let error = unsafe {
        pqcore_slhdsa128f_keygen(
            handle,
            output_buffer(&mut public_key),
            output_buffer(&mut secret_key),
            &mut output,
        )
    };
    assert!(error.is_ok());
    assert_eq!(output.written, 96);

    let mut signature = [0_u8; 17088];
    let mut output = service();
    // SAFETY: every descriptor references a live stack buffer of its length.
    let error = unsafe {
        pqcore_slhdsa128f_sign(
            handle,
            const_buffer(&secret_key),
            const_buffer(b"slhdsa message"),
            const_buffer(b""),
            output_buffer(&mut signature),
            &mut output,
        )
    };
    assert!(error.is_ok());
    assert_eq!(output.written, 17088);

    let mut output = service();
    // SAFETY: every descriptor references a live stack buffer of its length.
    let error = unsafe {
        pqcore_slhdsa128f_verify(
            handle,
            const_buffer(&public_key),
            const_buffer(b"slhdsa message"),
            const_buffer(b""),
            const_buffer(&signature),
            &mut output,
        )
    };
    assert!(error.is_ok());
    assert_eq!(output.written, 0);

    let mut output = service();
    // SAFETY: every descriptor references a live stack buffer of its length.
    let error = unsafe {
        pqcore_slhdsa128f_verify(
            handle,
            const_buffer(&public_key),
            const_buffer(b"tampered"),
            const_buffer(b""),
            const_buffer(&signature),
            &mut output,
        )
    };
    assert_eq!(error.code, pqcore_ffi::PQCORE_AUTHENTICATION_FAILED);

    secret_key.fill(0);
    assert!(pqcore_module_destroy(handle).is_ok());
}

// REQ: PQC-ALG-003
#[test]
#[ignore = "SLH-DSA-SHAKE-128s keygen/sign is slow unoptimised; runs in the ignored-tests release job"]
fn slhdsa_shake128s_services_roundtrip_through_the_c_abi() {
    let handle = initialized();
    let mut public_key = [0_u8; 32];
    let mut secret_key = [0_u8; 64];
    let mut output = service();
    // SAFETY: every descriptor references a live stack buffer of its length.
    let error = unsafe {
        pqcore_slhdsa_shake128s_keygen(
            handle,
            output_buffer(&mut public_key),
            output_buffer(&mut secret_key),
            &mut output,
        )
    };
    assert!(error.is_ok());
    assert_eq!(output.written, 96);

    let mut signature = [0_u8; 7856];
    let mut output = service();
    // SAFETY: every descriptor references a live stack buffer of its length.
    let error = unsafe {
        pqcore_slhdsa_shake128s_sign(
            handle,
            const_buffer(&secret_key),
            const_buffer(b"shake message"),
            const_buffer(b"ctx"),
            output_buffer(&mut signature),
            &mut output,
        )
    };
    assert!(error.is_ok());
    assert_eq!(output.written, 7856);

    let mut output = service();
    // SAFETY: every descriptor references a live stack buffer of its length.
    let error = unsafe {
        pqcore_slhdsa_shake128s_verify(
            handle,
            const_buffer(&public_key),
            const_buffer(b"shake message"),
            const_buffer(b"ctx"),
            const_buffer(&signature),
            &mut output,
        )
    };
    assert!(error.is_ok());
    assert_eq!(output.written, 0);

    secret_key.fill(0);
    assert!(pqcore_module_destroy(handle).is_ok());
}

// REQ: PQC-PORT-007
#[test]
fn service_buffer_descriptors_are_validated() {
    let handle = initialized();
    let key = [0_u8; 2400];
    let ciphertext = [0_u8; 1088];
    let mut shared = [0_u8; 32];
    let mut output = service();

    let mut short = output_buffer(&mut shared);
    short.len = 31;
    // SAFETY: the key and ciphertext are live; the output descriptor is
    // rejected by its length before any write.
    let error = unsafe {
        pqcore_mlkem768_decaps(
            handle,
            const_buffer(&key),
            const_buffer(&ciphertext),
            short,
            &mut output,
        )
    };
    assert_eq!(error.code, pqcore_ffi::PQCORE_INVALID_LENGTH);

    let mut reserved = output_buffer(&mut shared);
    reserved.reserved = 1;
    // SAFETY: the key and ciphertext are live; the reserved field is checked
    // before any write.
    let error = unsafe {
        pqcore_mlkem768_decaps(
            handle,
            const_buffer(&key),
            const_buffer(&ciphertext),
            reserved,
            &mut output,
        )
    };
    assert_eq!(error.code, PQCORE_INVALID_ARGUMENT);

    let null_output = PqcoreBuffer {
        data: core::ptr::null_mut(),
        len: 32,
        reserved: 0,
    };
    // SAFETY: null is explicitly part of the tested contract; it is rejected
    // before any dereference.
    let error = unsafe {
        pqcore_mlkem768_decaps(
            handle,
            const_buffer(&key),
            const_buffer(&ciphertext),
            null_output,
            &mut output,
        )
    };
    assert_eq!(error.code, PQCORE_INVALID_ARGUMENT);

    let mut unknown_class = 0xFF;
    let class_error = pqcore_module_declare_entropy_source(handle, unknown_class, 256);
    assert_eq!(class_error.code, PQCORE_INVALID_ARGUMENT);
    unknown_class = PQCORE_ENTROPY_CLASS_TEST_MOCK;
    assert!(pqcore_module_declare_entropy_source(handle, unknown_class, 256).is_ok());

    assert!(pqcore_module_destroy(handle).is_ok());
}
