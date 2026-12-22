//! Byte-level interop adapters for native peers.
//!
//! Each adapter is compiled only when its `PQCORE_*_DIR` is set at build time
//! (see `build.rs`), and only one adapter may be configured per build because
//! the peers all install OpenSSL-compatible library names. The C shims in
//! `c/` expose the same small ABI per peer, so the matrix cases below are
//! shared macros.
//!
//! Interop is functional evidence only. It is not ACVP/CMVP/FIPS 140-3
//! validation, and every registry row stays `draft`.

use std::ffi::c_void;

use crate::Matrix;

fn require_eq(label: &str, ours: &[u8], theirs: &[u8]) -> Result<(), String> {
    if ours == theirs {
        Ok(())
    } else {
        Err(format!(
            "{label} differs: pqcore {} ({} bytes), peer {} ({} bytes)",
            crate::to_hex(ours),
            ours.len(),
            crate::to_hex(theirs),
            theirs.len()
        ))
    }
}

/// Owns a peer key handle and frees it through the shim on drop.
struct NativeHandle {
    pointer: *mut c_void,
    free: unsafe extern "C" fn(*mut c_void),
}

impl NativeHandle {
    fn new(pointer: *mut c_void, free: unsafe extern "C" fn(*mut c_void)) -> Self {
        assert!(!pointer.is_null(), "native peer key construction failed");
        Self { pointer, free }
    }

    fn pointer(&self) -> *mut c_void {
        self.pointer
    }
}

impl Drop for NativeHandle {
    fn drop(&mut self) {
        unsafe { (self.free)(self.pointer) };
    }
}

/// KEM matrix rows shared by every native peer.
#[allow(unused_macros)]
macro_rules! kem_case {
    ($matrix:expr, $label:expr, $ours:ty, $ek:ty, $ct:ty, $alg:expr, $ct_bytes:expr, $name:literal) => {{
        let matrix = &mut *$matrix;
        let seed: [u8; 64] = crate::pattern_array(concat!("native-mlkem-keygen-", $name), 64);
        let d: [u8; 32] = seed[..32].try_into().expect("split d");
        let z: [u8; 32] = seed[32..].try_into().expect("split z");
        let (our_pk, our_sk) = <$ours>::keygen_derand(&d, &z).expect("pqcore keygen");
        let handle = NativeHandle::new(
            unsafe { kem_new($alg, seed.as_ptr(), seed.len()) },
            kem_free,
        );

        let mut their_pk = vec![0_u8; our_pk.as_bytes().len()];
        let mut their_pk_len = their_pk.len();
        assert_eq!(
            unsafe { kem_public($alg, handle.pointer(), their_pk.as_mut_ptr(), &mut their_pk_len) },
            1,
            concat!($name, ": native public key export failed")
        );
        their_pk.truncate(their_pk_len);

        matrix.check($label, "ML-KEM", $name, "keygen pk bytes", || {
            require_eq("encapsulation key", our_pk.as_bytes(), &their_pk)
        });

        matrix.check($label, "ML-KEM", $name, "their encaps -> our decaps", || {
            let mut their_ct = vec![0_u8; $ct_bytes];
            let mut their_ct_len = their_ct.len();
            let mut their_ss = vec![0_u8; 32];
            let mut their_ss_len = their_ss.len();
            if unsafe {
                kem_encap(
                    $alg,
                    their_pk.as_ptr(),
                    their_pk.len(),
                    their_ct.as_mut_ptr(),
                    &mut their_ct_len,
                    their_ss.as_mut_ptr(),
                    &mut their_ss_len,
                )
            } != 1
            {
                return Err("native encapsulation failed".into());
            }
            their_ct.truncate(their_ct_len);
            their_ss.truncate(their_ss_len);
            let ct = <$ct>::from_bytes(&their_ct)
                .map_err(|error| format!("pqcore rejected native ciphertext: {error}"))?;
            let our_ss = <$ours>::decaps(&our_sk, &ct)
                .map_err(|error| format!("pqcore decaps failed: {error}"))?;
            require_eq("shared secret", our_ss.as_secret_slice(), &their_ss)
        });

        matrix.check($label, "ML-KEM", $name, "our encaps -> their decaps", || {
            let their_ek = <$ek>::from_bytes(&their_pk)
                .map_err(|error| format!("pqcore rejected native pk: {error}"))?;
            let message: [u8; 32] =
                crate::pattern_array(concat!("native-mlkem-encaps-", $name), 32);
            let (our_ct, our_ss) = <$ours>::encaps_derand(&their_ek, &message)
                .map_err(|error| format!("pqcore encaps failed: {error}"))?;
            let mut their_ss = vec![0_u8; 32];
            let mut their_ss_len = their_ss.len();
            if unsafe {
                kem_decap(
                    $alg,
                    handle.pointer(),
                    our_ct.as_bytes().as_ptr(),
                    our_ct.as_bytes().len(),
                    their_ss.as_mut_ptr(),
                    &mut their_ss_len,
                )
            } != 1
            {
                return Err("native decapsulation failed".into());
            }
            their_ss.truncate(their_ss_len);
            require_eq("shared secret", our_ss.as_secret_slice(), &their_ss)
        });

        matrix.check($label, "ML-KEM", $name, "implicit rejection agreement", || {
            let mut ct = vec![0_u8; $ct_bytes];
            let mut ct_len = ct.len();
            let mut valid_ss = vec![0_u8; 32];
            let mut valid_ss_len = valid_ss.len();
            if unsafe {
                kem_encap(
                    $alg,
                    their_pk.as_ptr(),
                    their_pk.len(),
                    ct.as_mut_ptr(),
                    &mut ct_len,
                    valid_ss.as_mut_ptr(),
                    &mut valid_ss_len,
                )
            } != 1
            {
                return Err("native encapsulation failed".into());
            }
            ct.truncate(ct_len);
            valid_ss.truncate(valid_ss_len);
            let last = ct.len().wrapping_sub(1);
            ct[last] ^= 0x01;
            let mut their_ss = vec![0_u8; 32];
            let mut their_ss_len = their_ss.len();
            if unsafe {
                kem_decap(
                    $alg,
                    handle.pointer(),
                    ct.as_ptr(),
                    ct.len(),
                    their_ss.as_mut_ptr(),
                    &mut their_ss_len,
                )
            } != 1
            {
                return Err("native decapsulation failed".into());
            }
            their_ss.truncate(their_ss_len);
            let parsed = <$ct>::from_bytes(&ct)
                .map_err(|error| format!("pqcore rejected tampered ciphertext: {error}"))?;
            let our_ss = <$ours>::decaps(&our_sk, &parsed)
                .map_err(|error| format!("pqcore decaps failed: {error}"))?;
            require_eq("implicit-rejection secret", our_ss.as_secret_slice(), &their_ss)?;
            if our_ss.as_secret_slice() == valid_ss.as_slice() {
                return Err("native implicit rejection returned the valid secret".into());
            }
            Ok(())
        });

        matrix.check($label, "ML-KEM", $name, "malformed pk rejection", || {
            let truncated = their_pk
                .get(..their_pk.len().saturating_sub(1))
                .unwrap_or(&[]);
            let mut zero_ct_len = 0_usize;
            let mut zero_ss_len = 0_usize;
            let their_rejects = unsafe {
                kem_encap(
                    $alg,
                    truncated.as_ptr(),
                    truncated.len(),
                    std::ptr::null_mut(),
                    &mut zero_ct_len,
                    std::ptr::null_mut(),
                    &mut zero_ss_len,
                )
            } != 1;
            let our_rejects = <$ek>::from_bytes(truncated).is_err();
            if !their_rejects {
                return Err("native peer accepted a truncated encapsulation key".into());
            }
            if !our_rejects {
                return Err("pqcore accepted a truncated encapsulation key".into());
            }
            Ok(())
        });
    }};
}

/// ML-DSA matrix rows shared by every native peer.
#[allow(unused_macros)]
macro_rules! mldsa_case {
    ($matrix:expr, $label:expr, $ours:ty, $pk:ty, $sig:ty, $alg:expr, $name:literal) => {{
        let matrix = &mut *$matrix;
        let seed: [u8; 32] = crate::pattern_array(concat!("native-mldsa-keygen-", $name), 32);
        let (our_pk, our_sk) = <$ours>::keygen_derand(&seed).expect("pqcore keygen");
        let handle = NativeHandle::new(
            unsafe { sig_new($alg, seed.as_ptr(), seed.len()) },
            sig_free,
        );

        let mut their_pk = vec![0_u8; our_pk.as_bytes().len()];
        let mut their_pk_len = their_pk.len();
        assert_eq!(
            unsafe { sig_public($alg, handle.pointer(), their_pk.as_mut_ptr(), &mut their_pk_len) },
            1,
            concat!($name, ": native public key export failed")
        );
        their_pk.truncate(their_pk_len);

        matrix.check($label, "ML-DSA", $name, "keygen pk bytes", || {
            require_eq("verifying key", our_pk.as_bytes(), &their_pk)
        });

        let message = crate::pattern(concat!("native-mldsa-message-", $name), 59);
        let context = crate::pattern(concat!("native-mldsa-context-", $name), 7);
        let mut our_signature = <$sig>::from_bytes(&vec![0_u8; <$ours>::SIGNATURE_BYTES])
            .expect("signature sizing");
        <$ours>::sign(&our_sk, &message, &context, &[0_u8; 32], &mut our_signature)
            .expect("pqcore sign");
        let mut their_signature = vec![0_u8; <$ours>::SIGNATURE_BYTES];
        let mut their_signature_len = their_signature.len();
        assert_eq!(
            unsafe {
                sig_sign(
                    $alg,
                    handle.pointer(),
                    message.as_ptr(),
                    message.len(),
                    context.as_ptr(),
                    context.len(),
                    their_signature.as_mut_ptr(),
                    &mut their_signature_len,
                )
            },
            1,
            concat!($name, ": native sign failed")
        );
        their_signature.truncate(their_signature_len);

        matrix.check($label, "ML-DSA", $name, "our sign -> their verify", || {
            match unsafe {
                sig_verify(
                    $alg,
                    their_pk.as_ptr(),
                    their_pk.len(),
                    our_signature.as_bytes().as_ptr(),
                    our_signature.as_bytes().len(),
                    message.as_ptr(),
                    message.len(),
                    context.as_ptr(),
                    context.len(),
                )
            } {
                1 => Ok(()),
                0 => Err("native peer rejected a pqcore signature".into()),
                _ => Err("native verify errored".into()),
            }
        });

        matrix.check($label, "ML-DSA", $name, "their sign -> our verify", || {
            let our_pk_typed = <$pk>::from_bytes(&their_pk)
                .map_err(|error| format!("pqcore rejected native pk: {error}"))?;
            let our_sig_typed = <$sig>::from_bytes(&their_signature)
                .map_err(|error| format!("pqcore rejected native signature: {error}"))?;
            <$ours>::verify(&our_pk_typed, &message, &context, &our_sig_typed)
                .map_err(|error| format!("pqcore rejected a native signature: {error}"))
        });

        matrix.check($label, "ML-DSA", $name, "wrong context rejected", || {
            let mut wrong = context.clone();
            wrong.push(0x42);
            let peer_accepts = unsafe {
                sig_verify(
                    $alg,
                    their_pk.as_ptr(),
                    their_pk.len(),
                    their_signature.as_ptr(),
                    their_signature.len(),
                    message.as_ptr(),
                    message.len(),
                    wrong.as_ptr(),
                    wrong.len(),
                )
            } == 1;
            let our_pk_typed = <$pk>::from_bytes(&their_pk)
                .map_err(|error| format!("pqcore rejected native pk: {error}"))?;
            let our_sig_typed = <$sig>::from_bytes(&their_signature)
                .map_err(|error| format!("pqcore rejected native signature: {error}"))?;
            let our_accepts =
                <$ours>::verify(&our_pk_typed, &message, &wrong, &our_sig_typed).is_ok();
            if peer_accepts {
                return Err("native peer accepted a signature under the wrong context".into());
            }
            if our_accepts {
                return Err("pqcore accepted a signature under the wrong context".into());
            }
            Ok(())
        });

        matrix.check($label, "ML-DSA", $name, "tampered signature rejected", || {
            let mut tampered = their_signature.clone();
            let index = tampered.len() / 2;
            tampered[index] ^= 0x01;
            let peer_accepts = unsafe {
                sig_verify(
                    $alg,
                    their_pk.as_ptr(),
                    their_pk.len(),
                    tampered.as_ptr(),
                    tampered.len(),
                    message.as_ptr(),
                    message.len(),
                    context.as_ptr(),
                    context.len(),
                )
            } == 1;
            let our_pk_typed = <$pk>::from_bytes(&their_pk)
                .map_err(|error| format!("pqcore rejected native pk: {error}"))?;
            let our_accepts = match <$sig>::from_bytes(&tampered) {
                Ok(parsed) => <$ours>::verify(&our_pk_typed, &message, &context, &parsed).is_ok(),
                Err(_) => false,
            };
            if peer_accepts {
                return Err("native peer accepted a tampered signature".into());
            }
            if our_accepts {
                return Err("pqcore accepted a tampered signature".into());
            }
            Ok(())
        });
    }};
}

/// SLH-DSA matrix rows shared by every native peer.
#[allow(unused_macros)]
macro_rules! slhdsa_case {
    ($matrix:expr, $label:expr, $ours:ty, $pk:ty, $sig:ty, $alg:expr, $seed_len:literal, $name:literal) => {{
        let matrix = &mut *$matrix;
        let seed: [u8; $seed_len] =
            crate::pattern_array(concat!("native-slhdsa-keygen-", $name), $seed_len);
        let (our_pk, our_sk) = <$ours>::keygen_derand(&seed).expect("pqcore keygen");
        let handle = NativeHandle::new(
            unsafe { sig_new($alg, seed.as_ptr(), seed.len()) },
            sig_free,
        );

        let mut their_pk = vec![0_u8; our_pk.as_bytes().len()];
        let mut their_pk_len = their_pk.len();
        assert_eq!(
            unsafe { sig_public($alg, handle.pointer(), their_pk.as_mut_ptr(), &mut their_pk_len) },
            1,
            concat!($name, ": native public key export failed")
        );
        their_pk.truncate(their_pk_len);

        matrix.check($label, "SLH-DSA", $name, "keygen pk bytes", || {
            require_eq("verifying key", our_pk.as_bytes(), &their_pk)
        });

        let message = crate::pattern(concat!("native-slhdsa-message-", $name), 33);
        let context = crate::pattern(concat!("native-slhdsa-context-", $name), 5);
        let mut our_signature = <$sig>::from_bytes(&vec![0_u8; <$ours>::SIGNATURE_BYTES])
            .expect("signature sizing");
        <$ours>::sign_deterministic(&our_sk, &message, &context, &mut our_signature)
            .expect("pqcore sign");
        let mut their_signature = vec![0_u8; <$ours>::SIGNATURE_BYTES];
        let mut their_signature_len = their_signature.len();
        assert_eq!(
            unsafe {
                sig_sign(
                    $alg,
                    handle.pointer(),
                    message.as_ptr(),
                    message.len(),
                    context.as_ptr(),
                    context.len(),
                    their_signature.as_mut_ptr(),
                    &mut their_signature_len,
                )
            },
            1,
            concat!($name, ": native sign failed")
        );
        their_signature.truncate(their_signature_len);

        matrix.check($label, "SLH-DSA", $name, "our sign -> their verify", || {
            match unsafe {
                sig_verify(
                    $alg,
                    their_pk.as_ptr(),
                    their_pk.len(),
                    our_signature.as_bytes().as_ptr(),
                    our_signature.as_bytes().len(),
                    message.as_ptr(),
                    message.len(),
                    context.as_ptr(),
                    context.len(),
                )
            } {
                1 => Ok(()),
                0 => Err("native peer rejected a pqcore signature".into()),
                _ => Err("native verify errored".into()),
            }
        });

        matrix.check($label, "SLH-DSA", $name, "their sign -> our verify", || {
            let our_pk_typed = <$pk>::from_bytes(&their_pk)
                .map_err(|error| format!("pqcore rejected native pk: {error}"))?;
            let our_sig_typed = <$sig>::from_bytes(&their_signature)
                .map_err(|error| format!("pqcore rejected native signature: {error}"))?;
            <$ours>::verify(&our_pk_typed, &message, &context, &our_sig_typed)
                .map_err(|error| format!("pqcore rejected a native signature: {error}"))
        });

        matrix.check($label, "SLH-DSA", $name, "wrong context rejected", || {
            let mut wrong = context.clone();
            wrong.push(0x42);
            let peer_accepts = unsafe {
                sig_verify(
                    $alg,
                    their_pk.as_ptr(),
                    their_pk.len(),
                    their_signature.as_ptr(),
                    their_signature.len(),
                    message.as_ptr(),
                    message.len(),
                    wrong.as_ptr(),
                    wrong.len(),
                )
            } == 1;
            let our_pk_typed = <$pk>::from_bytes(&their_pk)
                .map_err(|error| format!("pqcore rejected native pk: {error}"))?;
            let our_sig_typed = <$sig>::from_bytes(&their_signature)
                .map_err(|error| format!("pqcore rejected native signature: {error}"))?;
            let our_accepts =
                <$ours>::verify(&our_pk_typed, &message, &wrong, &our_sig_typed).is_ok();
            if peer_accepts {
                return Err("native peer accepted a signature under the wrong context".into());
            }
            if our_accepts {
                return Err("pqcore accepted a signature under the wrong context".into());
            }
            Ok(())
        });

        matrix.check($label, "SLH-DSA", $name, "tampered signature rejected", || {
            let mut tampered = their_signature.clone();
            let index = tampered.len() / 2;
            tampered[index] ^= 0x01;
            let peer_accepts = unsafe {
                sig_verify(
                    $alg,
                    their_pk.as_ptr(),
                    their_pk.len(),
                    tampered.as_ptr(),
                    tampered.len(),
                    message.as_ptr(),
                    message.len(),
                    context.as_ptr(),
                    context.len(),
                )
            } == 1;
            let our_pk_typed = <$pk>::from_bytes(&their_pk)
                .map_err(|error| format!("pqcore rejected native pk: {error}"))?;
            let our_accepts = match <$sig>::from_bytes(&tampered) {
                Ok(parsed) => <$ours>::verify(&our_pk_typed, &message, &context, &parsed).is_ok(),
                Err(_) => false,
            };
            if peer_accepts {
                return Err("native peer accepted a tampered signature".into());
            }
            if our_accepts {
                return Err("pqcore accepted a tampered signature".into());
            }
            Ok(())
        });
    }};
}

#[cfg(pqcore_boringssl_adapter)]
pub mod boringssl {
    use std::ffi::c_void;
    use std::os::raw::c_int;

    use super::*;

    unsafe extern "C" {
        #[link_name = "bssl_kem_new"]
        fn kem_new(alg: c_int, seed: *const u8, seed_len: usize) -> *mut c_void;
        #[link_name = "bssl_kem_free"]
        fn kem_free(handle: *mut c_void);
        #[link_name = "bssl_kem_public"]
        fn kem_public(
            alg: c_int,
            handle: *const c_void,
            out: *mut u8,
            out_len: *mut usize,
        ) -> c_int;
        #[link_name = "bssl_kem_encap"]
        fn kem_encap(
            alg: c_int,
            pk: *const u8,
            pk_len: usize,
            ct: *mut u8,
            ct_len: *mut usize,
            ss: *mut u8,
            ss_len: *mut usize,
        ) -> c_int;
        #[link_name = "bssl_kem_decap"]
        fn kem_decap(
            alg: c_int,
            handle: *const c_void,
            ct: *const u8,
            ct_len: usize,
            ss: *mut u8,
            ss_len: *mut usize,
        ) -> c_int;
        #[link_name = "bssl_sig_new"]
        fn sig_new(alg: c_int, seed: *const u8, seed_len: usize) -> *mut c_void;
        #[link_name = "bssl_sig_free"]
        fn sig_free(handle: *mut c_void);
        #[link_name = "bssl_sig_public"]
        fn sig_public(
            alg: c_int,
            handle: *const c_void,
            out: *mut u8,
            out_len: *mut usize,
        ) -> c_int;
        #[link_name = "bssl_sig_sign"]
        fn sig_sign(
            alg: c_int,
            handle: *const c_void,
            msg: *const u8,
            msg_len: usize,
            ctx: *const u8,
            ctx_len: usize,
            sig: *mut u8,
            sig_len: *mut usize,
        ) -> c_int;
        #[link_name = "bssl_sig_verify"]
        fn sig_verify(
            alg: c_int,
            pk: *const u8,
            pk_len: usize,
            sig: *const u8,
            sig_len: usize,
            msg: *const u8,
            msg_len: usize,
            ctx: *const u8,
            ctx_len: usize,
        ) -> c_int;
    }

    /// Runs the BoringSSL byte-level matrix.
    pub fn run(matrix: &mut Matrix, _include_slow: bool) {
        let label = "BoringSSL (byte-level)";

        kem_case!(
            matrix,
            label,
            pqcore_mlkem::MlKem768,
            pqcore_mlkem::MlKem768EncapsulationKey,
            pqcore_mlkem::MlKem768Ciphertext,
            0,
            1088,
            "ML-KEM-768"
        );
        kem_case!(
            matrix,
            label,
            pqcore_mlkem::MlKem1024,
            pqcore_mlkem::MlKem1024EncapsulationKey,
            pqcore_mlkem::MlKem1024Ciphertext,
            1,
            1568,
            "ML-KEM-1024"
        );

        mldsa_case!(
            matrix,
            label,
            pqcore_mldsa::MlDsa44,
            pqcore_mldsa::MlDsa44PublicKey,
            pqcore_mldsa::MlDsa44Signature,
            0,
            "ML-DSA-44"
        );
        mldsa_case!(
            matrix,
            label,
            pqcore_mldsa::MlDsa65,
            pqcore_mldsa::MlDsa65PublicKey,
            pqcore_mldsa::MlDsa65Signature,
            1,
            "ML-DSA-65"
        );
        mldsa_case!(
            matrix,
            label,
            pqcore_mldsa::MlDsa87,
            pqcore_mldsa::MlDsa87PublicKey,
            pqcore_mldsa::MlDsa87Signature,
            2,
            "ML-DSA-87"
        );

        slhdsa_case!(
            matrix,
            label,
            pqcore_slhdsa::SlhDsaSha2_128s,
            pqcore_slhdsa::SlhDsaSha2_128sPublicKey,
            pqcore_slhdsa::SlhDsaSha2_128sSignature,
            3,
            48,
            "SLH-DSA-SHA2-128s"
        );
        slhdsa_case!(
            matrix,
            label,
            pqcore_slhdsa::SlhDsaShake256f,
            pqcore_slhdsa::SlhDsaShake256fPublicKey,
            pqcore_slhdsa::SlhDsaShake256fSignature,
            4,
            96,
            "SLH-DSA-SHAKE-256f"
        );
    }
}

#[cfg(pqcore_wolfssl_adapter)]
pub mod wolfssl {
    use std::ffi::c_void;
    use std::os::raw::c_int;

    use super::*;

    unsafe extern "C" {
        #[link_name = "wolf_kem_new"]
        fn kem_new(alg: c_int, seed: *const u8, seed_len: usize) -> *mut c_void;
        #[link_name = "wolf_kem_free"]
        fn kem_free(handle: *mut c_void);
        #[link_name = "wolf_kem_public"]
        fn kem_public(
            alg: c_int,
            handle: *const c_void,
            out: *mut u8,
            out_len: *mut usize,
        ) -> c_int;
        #[link_name = "wolf_kem_encap"]
        fn kem_encap(
            alg: c_int,
            pk: *const u8,
            pk_len: usize,
            ct: *mut u8,
            ct_len: *mut usize,
            ss: *mut u8,
            ss_len: *mut usize,
        ) -> c_int;
        #[link_name = "wolf_kem_decap"]
        fn kem_decap(
            alg: c_int,
            handle: *const c_void,
            ct: *const u8,
            ct_len: usize,
            ss: *mut u8,
            ss_len: *mut usize,
        ) -> c_int;
        #[link_name = "wolf_sig_new"]
        fn sig_new(alg: c_int, seed: *const u8, seed_len: usize) -> *mut c_void;
        #[link_name = "wolf_sig_free"]
        fn sig_free(handle: *mut c_void);
        #[link_name = "wolf_sig_public"]
        fn sig_public(
            alg: c_int,
            handle: *const c_void,
            out: *mut u8,
            out_len: *mut usize,
        ) -> c_int;
        #[link_name = "wolf_sig_sign"]
        fn sig_sign(
            alg: c_int,
            handle: *const c_void,
            msg: *const u8,
            msg_len: usize,
            ctx: *const u8,
            ctx_len: usize,
            sig: *mut u8,
            sig_len: *mut usize,
        ) -> c_int;
        #[link_name = "wolf_sig_verify"]
        fn sig_verify(
            alg: c_int,
            pk: *const u8,
            pk_len: usize,
            sig: *const u8,
            sig_len: usize,
            msg: *const u8,
            msg_len: usize,
            ctx: *const u8,
            ctx_len: usize,
        ) -> c_int;
    }

    /// Runs the wolfSSL byte-level matrix.
    pub fn run(matrix: &mut Matrix, _include_slow: bool) {
        let label = "wolfSSL/wolfCrypt (byte-level)";

        kem_case!(
            matrix,
            label,
            pqcore_mlkem::MlKem512,
            pqcore_mlkem::MlKem512EncapsulationKey,
            pqcore_mlkem::MlKem512Ciphertext,
            0,
            768,
            "ML-KEM-512"
        );
        kem_case!(
            matrix,
            label,
            pqcore_mlkem::MlKem768,
            pqcore_mlkem::MlKem768EncapsulationKey,
            pqcore_mlkem::MlKem768Ciphertext,
            1,
            1088,
            "ML-KEM-768"
        );
        kem_case!(
            matrix,
            label,
            pqcore_mlkem::MlKem1024,
            pqcore_mlkem::MlKem1024EncapsulationKey,
            pqcore_mlkem::MlKem1024Ciphertext,
            2,
            1568,
            "ML-KEM-1024"
        );

        mldsa_case!(
            matrix,
            label,
            pqcore_mldsa::MlDsa44,
            pqcore_mldsa::MlDsa44PublicKey,
            pqcore_mldsa::MlDsa44Signature,
            0,
            "ML-DSA-44"
        );
        mldsa_case!(
            matrix,
            label,
            pqcore_mldsa::MlDsa65,
            pqcore_mldsa::MlDsa65PublicKey,
            pqcore_mldsa::MlDsa65Signature,
            1,
            "ML-DSA-65"
        );
        mldsa_case!(
            matrix,
            label,
            pqcore_mldsa::MlDsa87,
            pqcore_mldsa::MlDsa87PublicKey,
            pqcore_mldsa::MlDsa87Signature,
            2,
            "ML-DSA-87"
        );

        slhdsa_case!(
            matrix,
            label,
            pqcore_slhdsa::SlhDsaShake128s,
            pqcore_slhdsa::SlhDsaShake128sPublicKey,
            pqcore_slhdsa::SlhDsaShake128sSignature,
            3,
            48,
            "SLH-DSA-SHAKE-128s"
        );
        slhdsa_case!(
            matrix,
            label,
            pqcore_slhdsa::SlhDsaShake256f,
            pqcore_slhdsa::SlhDsaShake256fPublicKey,
            pqcore_slhdsa::SlhDsaShake256fSignature,
            4,
            96,
            "SLH-DSA-SHAKE-256f"
        );
    }
}
///
/// The peer imports PQCore's raw public and secret keys instead of generating
/// its own, so there is no keygen-byte row; every row below still crosses the
/// implementation boundary in both directions.
#[allow(unused_macros)]
macro_rules! kem_import_case {
    ($matrix:expr, $label:expr, $ours:ty, $ek:ty, $ct:ty, $alg:expr, $ct_bytes:expr, $name:literal) => {{
        let matrix = &mut *$matrix;
        let seed: [u8; 64] = crate::pattern_array(concat!("native-mlkem-keygen-", $name), 64);
        let d: [u8; 32] = seed[..32].try_into().expect("split d");
        let z: [u8; 32] = seed[32..].try_into().expect("split z");
        let (our_pk, our_sk) = <$ours>::keygen_derand(&d, &z).expect("pqcore keygen");
        let handle = NativeHandle::new(
            unsafe {
                kem_new(
                    $alg,
                    our_pk.as_bytes().as_ptr(),
                    our_pk.as_bytes().len(),
                    our_sk.as_secret_slice().as_ptr(),
                    our_sk.as_secret_slice().len(),
                )
            },
            kem_free,
        );

        let mut their_pk = vec![0_u8; our_pk.as_bytes().len()];
        let mut their_pk_len = their_pk.len();
        assert_eq!(
            unsafe { kem_public(handle.pointer(), their_pk.as_mut_ptr(), &mut their_pk_len) },
            1,
            concat!($name, ": native public key export failed")
        );
        their_pk.truncate(their_pk_len);

        matrix.check(
            $label,
            "ML-KEM",
            $name,
            "public key from imported secret key",
            || require_eq("encapsulation key", our_pk.as_bytes(), &their_pk),
        );

        matrix.check($label, "ML-KEM", $name, "their encaps -> our decaps", || {
            let mut their_ct = vec![0_u8; $ct_bytes];
            let mut their_ct_len = their_ct.len();
            let mut their_ss = vec![0_u8; 32];
            let mut their_ss_len = their_ss.len();
            if unsafe {
                kem_encap(
                    $alg,
                    their_pk.as_ptr(),
                    their_pk.len(),
                    their_ct.as_mut_ptr(),
                    &mut their_ct_len,
                    their_ss.as_mut_ptr(),
                    &mut their_ss_len,
                )
            } != 1
            {
                return Err("native encapsulation failed".into());
            }
            their_ct.truncate(their_ct_len);
            their_ss.truncate(their_ss_len);
            let ct = <$ct>::from_bytes(&their_ct)
                .map_err(|error| format!("pqcore rejected native ciphertext: {error}"))?;
            let our_ss = <$ours>::decaps(&our_sk, &ct)
                .map_err(|error| format!("pqcore decaps failed: {error}"))?;
            require_eq("shared secret", our_ss.as_secret_slice(), &their_ss)
        });

        matrix.check($label, "ML-KEM", $name, "our encaps -> their decaps", || {
            let their_ek = <$ek>::from_bytes(&their_pk)
                .map_err(|error| format!("pqcore rejected native pk: {error}"))?;
            let message: [u8; 32] =
                crate::pattern_array(concat!("native-mlkem-encaps-", $name), 32);
            let (our_ct, our_ss) = <$ours>::encaps_derand(&their_ek, &message)
                .map_err(|error| format!("pqcore encaps failed: {error}"))?;
            let mut their_ss = vec![0_u8; 32];
            let mut their_ss_len = their_ss.len();
            if unsafe {
                kem_decap(
                    handle.pointer(),
                    our_ct.as_bytes().as_ptr(),
                    our_ct.as_bytes().len(),
                    their_ss.as_mut_ptr(),
                    &mut their_ss_len,
                )
            } != 1
            {
                return Err("native decapsulation failed".into());
            }
            their_ss.truncate(their_ss_len);
            require_eq("shared secret", our_ss.as_secret_slice(), &their_ss)
        });

        matrix.check($label, "ML-KEM", $name, "implicit rejection agreement", || {
            let mut ct = vec![0_u8; $ct_bytes];
            let mut ct_len = ct.len();
            let mut valid_ss = vec![0_u8; 32];
            let mut valid_ss_len = valid_ss.len();
            if unsafe {
                kem_encap(
                    $alg,
                    their_pk.as_ptr(),
                    their_pk.len(),
                    ct.as_mut_ptr(),
                    &mut ct_len,
                    valid_ss.as_mut_ptr(),
                    &mut valid_ss_len,
                )
            } != 1
            {
                return Err("native encapsulation failed".into());
            }
            ct.truncate(ct_len);
            valid_ss.truncate(valid_ss_len);
            let last = ct.len().wrapping_sub(1);
            ct[last] ^= 0x01;
            let mut their_ss = vec![0_u8; 32];
            let mut their_ss_len = their_ss.len();
            if unsafe {
                kem_decap(
                    handle.pointer(),
                    ct.as_ptr(),
                    ct.len(),
                    their_ss.as_mut_ptr(),
                    &mut their_ss_len,
                )
            } != 1
            {
                return Err("native decapsulation failed".into());
            }
            their_ss.truncate(their_ss_len);
            let parsed = <$ct>::from_bytes(&ct)
                .map_err(|error| format!("pqcore rejected tampered ciphertext: {error}"))?;
            let our_ss = <$ours>::decaps(&our_sk, &parsed)
                .map_err(|error| format!("pqcore decaps failed: {error}"))?;
            require_eq("implicit-rejection secret", our_ss.as_secret_slice(), &their_ss)?;
            if our_ss.as_secret_slice() == valid_ss.as_slice() {
                return Err("native implicit rejection returned the valid secret".into());
            }
            Ok(())
        });

        matrix.check($label, "ML-KEM", $name, "malformed pk rejection", || {
            let truncated = their_pk
                .get(..their_pk.len().saturating_sub(1))
                .unwrap_or(&[]);
            let mut zero_ct_len = 0_usize;
            let mut zero_ss_len = 0_usize;
            let their_rejects = unsafe {
                kem_encap(
                    $alg,
                    truncated.as_ptr(),
                    truncated.len(),
                    std::ptr::null_mut(),
                    &mut zero_ct_len,
                    std::ptr::null_mut(),
                    &mut zero_ss_len,
                )
            } != 1;
            let our_rejects = <$ek>::from_bytes(truncated).is_err();
            if !their_rejects {
                return Err("native peer accepted a truncated encapsulation key".into());
            }
            if !our_rejects {
                return Err("pqcore accepted a truncated encapsulation key".into());
            }
            Ok(())
        });
    }};
}

/// ML-DSA rows for a peer without seeded key generation.
#[allow(unused_macros)]
macro_rules! mldsa_import_case {
    ($matrix:expr, $label:expr, $ours:ty, $pk:ty, $sig:ty, $alg:expr, $name:literal) => {{
        let matrix = &mut *$matrix;
        let seed: [u8; 32] = crate::pattern_array(concat!("native-mldsa-keygen-", $name), 32);
        let (our_pk, our_sk) = <$ours>::keygen_derand(&seed).expect("pqcore keygen");
        let handle = NativeHandle::new(
            unsafe {
                sig_new(
                    $alg,
                    our_sk.as_secret_slice().as_ptr(),
                    our_sk.as_secret_slice().len(),
                )
            },
            sig_free,
        );

        let mut their_pk = vec![0_u8; our_pk.as_bytes().len()];
        let mut their_pk_len = their_pk.len();
        assert_eq!(
            unsafe { sig_public(handle.pointer(), their_pk.as_mut_ptr(), &mut their_pk_len) },
            1,
            concat!($name, ": native public key export failed")
        );
        their_pk.truncate(their_pk_len);

        matrix.check(
            $label,
            "ML-DSA",
            $name,
            "public key from imported secret key",
            || require_eq("verifying key", our_pk.as_bytes(), &their_pk),
        );

        let message = crate::pattern(concat!("native-mldsa-message-", $name), 59);
        let context = crate::pattern(concat!("native-mldsa-context-", $name), 7);
        let mut our_signature = <$sig>::from_bytes(&vec![0_u8; <$ours>::SIGNATURE_BYTES])
            .expect("signature sizing");
        <$ours>::sign(&our_sk, &message, &context, &[0_u8; 32], &mut our_signature)
            .expect("pqcore sign");
        let mut their_signature = vec![0_u8; <$ours>::SIGNATURE_BYTES];
        let mut their_signature_len = their_signature.len();
        assert_eq!(
            unsafe {
                sig_sign(
                    handle.pointer(),
                    message.as_ptr(),
                    message.len(),
                    context.as_ptr(),
                    context.len(),
                    their_signature.as_mut_ptr(),
                    &mut their_signature_len,
                )
            },
            1,
            concat!($name, ": native sign failed")
        );
        their_signature.truncate(their_signature_len);

        matrix.check($label, "ML-DSA", $name, "our sign -> their verify", || {
            match unsafe {
                sig_verify(
                    $alg,
                    their_pk.as_ptr(),
                    their_pk.len(),
                    our_signature.as_bytes().as_ptr(),
                    our_signature.as_bytes().len(),
                    message.as_ptr(),
                    message.len(),
                    context.as_ptr(),
                    context.len(),
                )
            } {
                1 => Ok(()),
                0 => Err("native peer rejected a pqcore signature".into()),
                _ => Err("native verify errored".into()),
            }
        });

        matrix.check($label, "ML-DSA", $name, "their sign -> our verify", || {
            let our_pk_typed = <$pk>::from_bytes(&their_pk)
                .map_err(|error| format!("pqcore rejected native pk: {error}"))?;
            let our_sig_typed = <$sig>::from_bytes(&their_signature)
                .map_err(|error| format!("pqcore rejected native signature: {error}"))?;
            <$ours>::verify(&our_pk_typed, &message, &context, &our_sig_typed)
                .map_err(|error| format!("pqcore rejected a native signature: {error}"))
        });

        matrix.check($label, "ML-DSA", $name, "wrong context rejected", || {
            let mut wrong = context.clone();
            wrong.push(0x42);
            let peer_accepts = unsafe {
                sig_verify(
                    $alg,
                    their_pk.as_ptr(),
                    their_pk.len(),
                    their_signature.as_ptr(),
                    their_signature.len(),
                    message.as_ptr(),
                    message.len(),
                    wrong.as_ptr(),
                    wrong.len(),
                )
            } == 1;
            let our_pk_typed = <$pk>::from_bytes(&their_pk)
                .map_err(|error| format!("pqcore rejected native pk: {error}"))?;
            let our_sig_typed = <$sig>::from_bytes(&their_signature)
                .map_err(|error| format!("pqcore rejected native signature: {error}"))?;
            let our_accepts =
                <$ours>::verify(&our_pk_typed, &message, &wrong, &our_sig_typed).is_ok();
            if peer_accepts {
                return Err("native peer accepted a signature under the wrong context".into());
            }
            if our_accepts {
                return Err("pqcore accepted a signature under the wrong context".into());
            }
            Ok(())
        });

        matrix.check($label, "ML-DSA", $name, "tampered signature rejected", || {
            let mut tampered = their_signature.clone();
            let index = tampered.len() / 2;
            tampered[index] ^= 0x01;
            let peer_accepts = unsafe {
                sig_verify(
                    $alg,
                    their_pk.as_ptr(),
                    their_pk.len(),
                    tampered.as_ptr(),
                    tampered.len(),
                    message.as_ptr(),
                    message.len(),
                    context.as_ptr(),
                    context.len(),
                )
            } == 1;
            let our_pk_typed = <$pk>::from_bytes(&their_pk)
                .map_err(|error| format!("pqcore rejected native pk: {error}"))?;
            let our_accepts = match <$sig>::from_bytes(&tampered) {
                Ok(parsed) => <$ours>::verify(&our_pk_typed, &message, &context, &parsed).is_ok(),
                Err(_) => false,
            };
            if peer_accepts {
                return Err("native peer accepted a tampered signature".into());
            }
            if our_accepts {
                return Err("pqcore accepted a tampered signature".into());
            }
            Ok(())
        });
    }};
}

#[cfg(pqcore_awslc_adapter)]
pub mod awslc {
    use std::ffi::c_void;
    use std::os::raw::c_int;

    use super::*;

    unsafe extern "C" {
        #[link_name = "aws_kem_new"]
        fn kem_new(
            alg: c_int,
            pk: *const u8,
            pk_len: usize,
            sk: *const u8,
            sk_len: usize,
        ) -> *mut c_void;
        #[link_name = "aws_kem_free"]
        fn kem_free(handle: *mut c_void);
        #[link_name = "aws_kem_public"]
        fn kem_public(handle: *const c_void, out: *mut u8, out_len: *mut usize) -> c_int;
        #[link_name = "aws_kem_encap"]
        fn kem_encap(
            alg: c_int,
            pk: *const u8,
            pk_len: usize,
            ct: *mut u8,
            ct_len: *mut usize,
            ss: *mut u8,
            ss_len: *mut usize,
        ) -> c_int;
        #[link_name = "aws_kem_decap"]
        fn kem_decap(
            handle: *const c_void,
            ct: *const u8,
            ct_len: usize,
            ss: *mut u8,
            ss_len: *mut usize,
        ) -> c_int;
        #[link_name = "aws_sig_new"]
        fn sig_new(alg: c_int, sk: *const u8, sk_len: usize) -> *mut c_void;
        #[link_name = "aws_sig_free"]
        fn sig_free(handle: *mut c_void);
        #[link_name = "aws_sig_public"]
        fn sig_public(handle: *const c_void, out: *mut u8, out_len: *mut usize) -> c_int;
        #[link_name = "aws_sig_sign"]
        fn sig_sign(
            handle: *const c_void,
            msg: *const u8,
            msg_len: usize,
            ctx: *const u8,
            ctx_len: usize,
            sig: *mut u8,
            sig_len: *mut usize,
        ) -> c_int;
        #[link_name = "aws_sig_verify"]
        fn sig_verify(
            alg: c_int,
            pk: *const u8,
            pk_len: usize,
            sig: *const u8,
            sig_len: usize,
            msg: *const u8,
            msg_len: usize,
            ctx: *const u8,
            ctx_len: usize,
        ) -> c_int;
    }

    /// Runs the AWS-LC byte-level matrix.
    pub fn run(matrix: &mut Matrix, _include_slow: bool) {
        let label = "AWS-LC (byte-level)";

        kem_import_case!(
            matrix,
            label,
            pqcore_mlkem::MlKem512,
            pqcore_mlkem::MlKem512EncapsulationKey,
            pqcore_mlkem::MlKem512Ciphertext,
            0,
            768,
            "ML-KEM-512"
        );
        kem_import_case!(
            matrix,
            label,
            pqcore_mlkem::MlKem768,
            pqcore_mlkem::MlKem768EncapsulationKey,
            pqcore_mlkem::MlKem768Ciphertext,
            1,
            1088,
            "ML-KEM-768"
        );
        kem_import_case!(
            matrix,
            label,
            pqcore_mlkem::MlKem1024,
            pqcore_mlkem::MlKem1024EncapsulationKey,
            pqcore_mlkem::MlKem1024Ciphertext,
            2,
            1568,
            "ML-KEM-1024"
        );

        mldsa_import_case!(
            matrix,
            label,
            pqcore_mldsa::MlDsa44,
            pqcore_mldsa::MlDsa44PublicKey,
            pqcore_mldsa::MlDsa44Signature,
            0,
            "ML-DSA-44"
        );
        mldsa_import_case!(
            matrix,
            label,
            pqcore_mldsa::MlDsa65,
            pqcore_mldsa::MlDsa65PublicKey,
            pqcore_mldsa::MlDsa65Signature,
            1,
            "ML-DSA-65"
        );
        mldsa_import_case!(
            matrix,
            label,
            pqcore_mldsa::MlDsa87,
            pqcore_mldsa::MlDsa87PublicKey,
            pqcore_mldsa::MlDsa87Signature,
            2,
            "ML-DSA-87"
        );

        matrix.unavailable(
            "AWS-LC (byte-level)",
            "SLH-DSA",
            "all",
            "all",
            "AWS-LC exposes no SLH-DSA API (no SLH-DSA NID or raw-key constructor)",
        );
    }
}
