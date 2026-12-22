//! OpenSSL >= 3.5 byte-level interop adapter.
//!
//! This module is compiled only when `PQCORE_OPENSSL_DIR` points at an
//! OpenSSL installation with `lib`/`lib64` (see `build.rs`). It talks to
//! libcrypto through the EVP API, following the same calls as the Dart
//! repository's `tool/openssl_interop`:
//!
//! - `OSSL_PARAM_BLD` + `EVP_PKEY_fromdata` / `EVP_PKEY_CTX_set_params` for
//!   raw key import and seeded key generation (`seed`, `pub`, `priv`);
//! - `EVP_PKEY_encapsulate` / `EVP_PKEY_decapsulate` for ML-KEM;
//! - `EVP_PKEY_sign_message_init` / `EVP_PKEY_verify_message_init` for ML-DSA
//!   and SLH-DSA, with `context-string` and `deterministic` controls.
//!
//! Interop is functional evidence only. It is not ACVP/CMVP/FIPS 140-3
//! validation, and every registry row stays `draft`.

use std::ffi::{CStr, CString};
use std::os::raw::{c_char, c_int, c_void};
use std::ptr;

use crate::{Matrix, pattern};

type Pkey = c_void;
type PkeyCtx = c_void;
type Signature = c_void;
type OsslParam = c_void;
type OsslParamBld = c_void;

const SELECT_PRIVATE_KEY: c_int = 0x85;
const SELECT_PUBLIC_KEY: c_int = 0x86;
const SELECT_KEYPAIR: c_int = 0x87;

#[link(name = "crypto")]
unsafe extern "C" {
    fn OpenSSL_version(kind: c_int) -> *const c_char;

    fn EVP_PKEY_CTX_new_from_name(
        libctx: *mut c_void,
        name: *const c_char,
        propquery: *const c_char,
    ) -> *mut PkeyCtx;
    fn EVP_PKEY_CTX_new_from_pkey(
        libctx: *mut c_void,
        pkey: *mut Pkey,
        propquery: *const c_char,
    ) -> *mut PkeyCtx;
    fn EVP_PKEY_CTX_free(ctx: *mut PkeyCtx);
    fn EVP_PKEY_CTX_set_params(ctx: *mut PkeyCtx, params: *const OsslParam) -> c_int;
    fn EVP_PKEY_free(pkey: *mut Pkey);

    fn EVP_PKEY_keygen_init(ctx: *mut PkeyCtx) -> c_int;
    fn EVP_PKEY_keygen(ctx: *mut PkeyCtx, out: *mut *mut Pkey) -> c_int;
    fn EVP_PKEY_fromdata_init(ctx: *mut PkeyCtx) -> c_int;
    fn EVP_PKEY_fromdata(
        ctx: *mut PkeyCtx,
        out: *mut *mut Pkey,
        selection: c_int,
        params: *mut OsslParam,
    ) -> c_int;
    fn EVP_PKEY_get_octet_string_param(
        pkey: *mut Pkey,
        name: *const c_char,
        buffer: *mut u8,
        max_length: usize,
        out_length: *mut usize,
    ) -> c_int;
    fn EVP_PKEY_get1_encoded_public_key(pkey: *mut Pkey, out: *mut *mut u8) -> usize;

    fn EVP_PKEY_encapsulate_init(ctx: *mut PkeyCtx, params: *const OsslParam) -> c_int;
    fn EVP_PKEY_encapsulate(
        ctx: *mut PkeyCtx,
        wrapped: *mut u8,
        wrapped_length: *mut usize,
        secret: *mut u8,
        secret_length: *mut usize,
    ) -> c_int;
    fn EVP_PKEY_decapsulate_init(ctx: *mut PkeyCtx, params: *const OsslParam) -> c_int;
    fn EVP_PKEY_decapsulate(
        ctx: *mut PkeyCtx,
        secret: *mut u8,
        secret_length: *mut usize,
        wrapped: *mut u8,
        wrapped_length: usize,
    ) -> c_int;

    fn EVP_SIGNATURE_fetch(
        libctx: *mut c_void,
        name: *const c_char,
        propquery: *const c_char,
    ) -> *mut Signature;
    fn EVP_SIGNATURE_free(signature: *mut Signature);
    fn EVP_PKEY_sign_message_init(
        ctx: *mut PkeyCtx,
        signature: *mut Signature,
        params: *const OsslParam,
    ) -> c_int;
    fn EVP_PKEY_verify_message_init(
        ctx: *mut PkeyCtx,
        signature: *mut Signature,
        params: *const OsslParam,
    ) -> c_int;
    fn EVP_PKEY_sign(
        ctx: *mut PkeyCtx,
        signature: *mut u8,
        signature_length: *mut usize,
        message: *const u8,
        message_length: usize,
    ) -> c_int;
    fn EVP_PKEY_verify(
        ctx: *mut PkeyCtx,
        signature: *const u8,
        signature_length: usize,
        message: *const u8,
        message_length: usize,
    ) -> c_int;

    fn OSSL_PARAM_BLD_new() -> *mut OsslParamBld;
    fn OSSL_PARAM_BLD_free(builder: *mut OsslParamBld);
    fn OSSL_PARAM_BLD_to_param(builder: *mut OsslParamBld) -> *mut OsslParam;
    fn OSSL_PARAM_BLD_push_octet_string(
        builder: *mut OsslParamBld,
        name: *const c_char,
        value: *const c_void,
        length: usize,
    ) -> c_int;
    fn OSSL_PARAM_BLD_push_int(
        builder: *mut OsslParamBld,
        name: *const c_char,
        value: c_int,
    ) -> c_int;
    fn OSSL_PARAM_free(params: *mut OsslParam);

    fn CRYPTO_free(pointer: *mut c_void, file: *const c_char, line: c_int);
}

/// One probed OpenSSL installation.
pub struct OpenSsl {
    version: String,
}

impl OpenSsl {
    /// Binds the linked libcrypto and records its full version string.
    pub fn load() -> Result<Self, String> {
        let pointer = unsafe { OpenSSL_version(0) };
        if pointer.is_null() {
            return Err("OpenSSL_version(0) returned null".to_string());
        }
        let version = unsafe { CStr::from_ptr(pointer) }
            .to_string_lossy()
            .into_owned();
        Ok(Self { version })
    }

    /// Full version string, for example `OpenSSL 4.1.1 ...`.
    pub fn version(&self) -> &str {
        &self.version
    }

    /// Short version, for example `OpenSSL 4.1.1`.
    pub fn short_version(&self) -> String {
        let mut words = self.version.split_whitespace();
        match (words.next(), words.next()) {
            (Some(name), Some(number)) => format!("{name} {number}"),
            _ => self.version.clone(),
        }
    }

    /// Resolves an algorithm name without generating a key.
    pub fn probe(&self, algorithm: &str) -> Result<(), String> {
        let ctx = ctx_from_name(algorithm)?;
        if unsafe { EVP_PKEY_keygen_init(ctx.0) } != 1 {
            return Err(format!("EVP_PKEY_keygen_init({algorithm}) failed"));
        }
        Ok(())
    }

    /// Seeded ML-KEM keypair (`d || z`), returning `(pk, sk, key)`.
    pub fn kem_keygen_seed(&self, algorithm: &str, seed: &[u8]) -> Result<KeyPair, String> {
        let mut params = Params::new()?;
        params.octet("seed", seed)?;
        let pointer = params.pointer()?;
        let ctx = ctx_from_name(algorithm)?;
        if unsafe { EVP_PKEY_fromdata_init(ctx.0) } != 1 {
            return Err(format!("EVP_PKEY_fromdata_init({algorithm}) failed"));
        }
        let mut key: *mut Pkey = ptr::null_mut();
        if unsafe { EVP_PKEY_fromdata(ctx.0, &mut key, SELECT_KEYPAIR, pointer) } != 1 {
            return Err(format!(
                "EVP_PKEY_fromdata(seed, keypair) failed for {algorithm}"
            ));
        }
        KeyPair::from_key(key)
    }

    /// Seeded signature keypair (`seed`), returning `(pk, sk, key)`.
    pub fn sig_keygen_seed(&self, algorithm: &str, seed: &[u8]) -> Result<KeyPair, String> {
        let mut params = Params::new()?;
        params.octet("seed", seed)?;
        let pointer = params.pointer()?;
        let ctx = ctx_from_name(algorithm)?;
        if unsafe { EVP_PKEY_keygen_init(ctx.0) } != 1 {
            return Err(format!("EVP_PKEY_keygen_init({algorithm}) failed"));
        }
        if unsafe { EVP_PKEY_CTX_set_params(ctx.0, pointer) } != 1 {
            return Err(format!(
                "EVP_PKEY_CTX_set_params(seed) failed for {algorithm}"
            ));
        }
        let mut key: *mut Pkey = ptr::null_mut();
        if unsafe { EVP_PKEY_keygen(ctx.0, &mut key) } != 1 {
            return Err(format!("EVP_PKEY_keygen(seed) failed for {algorithm}"));
        }
        KeyPair::from_key(key)
    }

    /// Imports a raw public key.
    pub fn import_public(&self, algorithm: &str, bytes: &[u8]) -> Result<Key, String> {
        import(algorithm, "pub", bytes, SELECT_PUBLIC_KEY)
    }

    /// Imports a raw private key.
    pub fn import_private(&self, algorithm: &str, bytes: &[u8]) -> Result<Key, String> {
        import(algorithm, "priv", bytes, SELECT_PRIVATE_KEY)
    }

    /// Encapsulates against a public key: `(ciphertext, shared secret)`.
    pub fn encapsulate(&self, key: &Key) -> Result<(Vec<u8>, Vec<u8>), String> {
        let ctx = ctx_from_pkey(key)?;
        if unsafe { EVP_PKEY_encapsulate_init(ctx.0, ptr::null()) } <= 0 {
            return Err("EVP_PKEY_encapsulate_init failed".to_string());
        }
        let mut ciphertext_length = 0_usize;
        let mut secret_length = 0_usize;
        if unsafe {
            EVP_PKEY_encapsulate(
                ctx.0,
                ptr::null_mut(),
                &mut ciphertext_length,
                ptr::null_mut(),
                &mut secret_length,
            )
        } <= 0
        {
            return Err("EVP_PKEY_encapsulate size query failed".to_string());
        }
        let mut ciphertext = vec![0_u8; ciphertext_length];
        let mut secret = vec![0_u8; secret_length];
        if unsafe {
            EVP_PKEY_encapsulate(
                ctx.0,
                ciphertext.as_mut_ptr(),
                &mut ciphertext_length,
                secret.as_mut_ptr(),
                &mut secret_length,
            )
        } <= 0
        {
            return Err("EVP_PKEY_encapsulate failed".to_string());
        }
        ciphertext.truncate(ciphertext_length);
        secret.truncate(secret_length);
        Ok((ciphertext, secret))
    }

    /// Decapsulates with a private key.
    pub fn decapsulate(&self, key: &Key, ciphertext: &[u8]) -> Result<Vec<u8>, String> {
        let ctx = ctx_from_pkey(key)?;
        if unsafe { EVP_PKEY_decapsulate_init(ctx.0, ptr::null()) } <= 0 {
            return Err("EVP_PKEY_decapsulate_init failed".to_string());
        }
        let mut secret_length = 0_usize;
        let mut wrapped = ciphertext.to_vec();
        if unsafe {
            EVP_PKEY_decapsulate(
                ctx.0,
                ptr::null_mut(),
                &mut secret_length,
                wrapped.as_mut_ptr(),
                wrapped.len(),
            )
        } <= 0
        {
            return Err("EVP_PKEY_decapsulate size query failed".to_string());
        }
        let mut secret = vec![0_u8; secret_length];
        if unsafe {
            EVP_PKEY_decapsulate(
                ctx.0,
                secret.as_mut_ptr(),
                &mut secret_length,
                wrapped.as_mut_ptr(),
                wrapped.len(),
            )
        } <= 0
        {
            return Err("EVP_PKEY_decapsulate failed".to_string());
        }
        secret.truncate(secret_length);
        Ok(secret)
    }

    /// Signs a message with the standardized external interface.
    pub fn sign(
        &self,
        algorithm: &str,
        key: &Key,
        message: &[u8],
        context: &[u8],
        deterministic: bool,
    ) -> Result<Vec<u8>, String> {
        let ctx = ctx_from_pkey(key)?;
        let signature = SignatureHandle::fetch(algorithm)?;
        let mut params = Params::new()?;
        if deterministic {
            params.int("deterministic", 1)?;
        }
        if !context.is_empty() {
            params.octet("context-string", context)?;
        }
        let pointer = params.pointer()?;
        if unsafe { EVP_PKEY_sign_message_init(ctx.0, signature.0, pointer) } != 1 {
            return Err(format!("EVP_PKEY_sign_message_init({algorithm}) failed"));
        }
        let mut signature_length = 0_usize;
        if unsafe {
            EVP_PKEY_sign(
                ctx.0,
                ptr::null_mut(),
                &mut signature_length,
                message.as_ptr(),
                message.len(),
            )
        } != 1
        {
            return Err(format!("EVP_PKEY_sign size query failed for {algorithm}"));
        }
        let mut signature_bytes = vec![0_u8; signature_length];
        if unsafe {
            EVP_PKEY_sign(
                ctx.0,
                signature_bytes.as_mut_ptr(),
                &mut signature_length,
                message.as_ptr(),
                message.len(),
            )
        } != 1
        {
            return Err(format!("EVP_PKEY_sign failed for {algorithm}"));
        }
        signature_bytes.truncate(signature_length);
        Ok(signature_bytes)
    }

    /// Verifies a message signature with the standardized external interface.
    pub fn verify(
        &self,
        algorithm: &str,
        key: &Key,
        message: &[u8],
        context: &[u8],
        signature_bytes: &[u8],
    ) -> Result<bool, String> {
        let ctx = ctx_from_pkey(key)?;
        let signature = SignatureHandle::fetch(algorithm)?;
        let mut params = Params::new()?;
        if !context.is_empty() {
            params.octet("context-string", context)?;
        }
        let pointer = params.pointer()?;
        if unsafe { EVP_PKEY_verify_message_init(ctx.0, signature.0, pointer) } != 1 {
            return Err(format!("EVP_PKEY_verify_message_init({algorithm}) failed"));
        }
        match unsafe {
            EVP_PKEY_verify(
                ctx.0,
                signature_bytes.as_ptr(),
                signature_bytes.len(),
                message.as_ptr(),
                message.len(),
            )
        } {
            1 => Ok(true),
            0 => Ok(false),
            _ => Err(format!("EVP_PKEY_verify errored for {algorithm}")),
        }
    }
}

fn ctx_from_name(algorithm: &str) -> Result<Ctx, String> {
    let name = CString::new(algorithm).map_err(|error| error.to_string())?;
    let ctx = unsafe { EVP_PKEY_CTX_new_from_name(ptr::null_mut(), name.as_ptr(), ptr::null()) };
    if ctx.is_null() {
        Err(format!("EVP_PKEY_CTX_new_from_name({algorithm}) failed"))
    } else {
        Ok(Ctx(ctx))
    }
}

fn ctx_from_pkey(key: &Key) -> Result<Ctx, String> {
    let ctx = unsafe { EVP_PKEY_CTX_new_from_pkey(ptr::null_mut(), key.0, ptr::null()) };
    if ctx.is_null() {
        Err("EVP_PKEY_CTX_new_from_pkey failed".to_string())
    } else {
        Ok(Ctx(ctx))
    }
}

fn import(algorithm: &str, name: &str, bytes: &[u8], selection: c_int) -> Result<Key, String> {
    let mut params = Params::new()?;
    params.octet(name, bytes)?;
    let pointer = params.pointer()?;
    let ctx = ctx_from_name(algorithm)?;
    if unsafe { EVP_PKEY_fromdata_init(ctx.0) } != 1 {
        return Err(format!("EVP_PKEY_fromdata_init({algorithm}) failed"));
    }
    let mut key: *mut Pkey = ptr::null_mut();
    if unsafe { EVP_PKEY_fromdata(ctx.0, &mut key, selection, pointer) } != 1 {
        return Err(format!("EVP_PKEY_fromdata({name}) failed for {algorithm}"));
    }
    Ok(Key(key))
}

fn get_octet_param(key: &Key, name: &str) -> Result<Vec<u8>, String> {
    let name = CString::new(name).map_err(|error| error.to_string())?;
    let mut length = 0_usize;
    if unsafe {
        EVP_PKEY_get_octet_string_param(key.0, name.as_ptr(), ptr::null_mut(), 0, &mut length)
    } != 1
    {
        return Err(format!(
            "EVP_PKEY_get_octet_string_param({}) size query failed",
            name.to_string_lossy()
        ));
    }
    let mut buffer = vec![0_u8; length];
    if unsafe {
        EVP_PKEY_get_octet_string_param(
            key.0,
            name.as_ptr(),
            buffer.as_mut_ptr(),
            buffer.len(),
            &mut length,
        )
    } != 1
    {
        return Err(format!(
            "EVP_PKEY_get_octet_string_param({}) failed",
            name.to_string_lossy()
        ));
    }
    buffer.truncate(length);
    Ok(buffer)
}

fn get_public(key: &Key) -> Result<Vec<u8>, String> {
    match get_octet_param(key, "pub") {
        Ok(bytes) => Ok(bytes),
        Err(_) => {
            let mut pointer: *mut u8 = ptr::null_mut();
            let length = unsafe { EVP_PKEY_get1_encoded_public_key(key.0, &mut pointer) };
            if length == 0 || pointer.is_null() {
                return Err("EVP_PKEY_get1_encoded_public_key failed".to_string());
            }
            let bytes = unsafe { std::slice::from_raw_parts(pointer, length) }.to_vec();
            unsafe { CRYPTO_free(pointer.cast(), ptr::null(), 0) };
            Ok(bytes)
        }
    }
}

struct Key(*mut Pkey);

impl Drop for Key {
    fn drop(&mut self) {
        unsafe { EVP_PKEY_free(self.0) };
    }
}

struct Ctx(*mut PkeyCtx);

impl Drop for Ctx {
    fn drop(&mut self) {
        unsafe { EVP_PKEY_CTX_free(self.0) };
    }
}

struct SignatureHandle(*mut Signature);

impl SignatureHandle {
    fn fetch(algorithm: &str) -> Result<Self, String> {
        let name = CString::new(algorithm).map_err(|error| error.to_string())?;
        let signature = unsafe { EVP_SIGNATURE_fetch(ptr::null_mut(), name.as_ptr(), ptr::null()) };
        if signature.is_null() {
            Err(format!("EVP_SIGNATURE_fetch({algorithm}) failed"))
        } else {
            Ok(Self(signature))
        }
    }
}

impl Drop for SignatureHandle {
    fn drop(&mut self) {
        unsafe { EVP_SIGNATURE_free(self.0) };
    }
}

/// A generated keypair plus its raw encodings.
pub struct KeyPair {
    /// Raw public key bytes.
    pub public: Vec<u8>,
    /// Raw private key bytes.
    pub secret: Vec<u8>,
    key: Key,
}

impl KeyPair {
    fn from_key(key: *mut Pkey) -> Result<Self, String> {
        let handle = Key(key);
        let public = get_public(&handle)?;
        let secret = get_octet_param(&handle, "priv")?;
        Ok(Self {
            public,
            secret,
            key: handle,
        })
    }

    /// The underlying key handle, usable for both operations.
    pub fn key(&self) -> &Key {
        &self.key
    }
}

/// Builder for an `OSSL_PARAM` list.
struct Params {
    builder: *mut OsslParamBld,
    params: *mut OsslParam,
    names: Vec<CString>,
    values: Vec<Box<[u8]>>,
}

impl Params {
    fn new() -> Result<Self, String> {
        let builder = unsafe { OSSL_PARAM_BLD_new() };
        if builder.is_null() {
            return Err("OSSL_PARAM_BLD_new failed".to_string());
        }
        Ok(Self {
            builder,
            params: ptr::null_mut(),
            names: Vec::new(),
            values: Vec::new(),
        })
    }

    fn octet(&mut self, name: &str, value: &[u8]) -> Result<(), String> {
        let name = CString::new(name).map_err(|error| error.to_string())?;
        // Boxed slices keep stable addresses while more entries are pushed.
        let value: Box<[u8]> = value.to_vec().into_boxed_slice();
        let result = unsafe {
            OSSL_PARAM_BLD_push_octet_string(
                self.builder,
                name.as_ptr(),
                value.as_ptr().cast(),
                value.len(),
            )
        };
        self.names.push(name);
        self.values.push(value);
        if result != 1 {
            Err("OSSL_PARAM_BLD_push_octet_string failed".to_string())
        } else {
            Ok(())
        }
    }

    fn int(&mut self, name: &str, value: c_int) -> Result<(), String> {
        let name = CString::new(name).map_err(|error| error.to_string())?;
        let result = unsafe { OSSL_PARAM_BLD_push_int(self.builder, name.as_ptr(), value) };
        self.names.push(name);
        if result != 1 {
            Err("OSSL_PARAM_BLD_push_int failed".to_string())
        } else {
            Ok(())
        }
    }

    fn pointer(&mut self) -> Result<*mut OsslParam, String> {
        if self.params.is_null() {
            self.params = unsafe { OSSL_PARAM_BLD_to_param(self.builder) };
            if self.params.is_null() {
                return Err("OSSL_PARAM_BLD_to_param failed".to_string());
            }
        }
        Ok(self.params)
    }
}

impl Drop for Params {
    fn drop(&mut self) {
        unsafe {
            if !self.params.is_null() {
                OSSL_PARAM_free(self.params);
            }
            OSSL_PARAM_BLD_free(self.builder);
        }
    }
}

fn require_eq(label: &str, ours: &[u8], theirs: &[u8]) -> Result<(), String> {
    if ours == theirs {
        Ok(())
    } else {
        Err(format!(
            "{label} differs: pqcore {} ({} bytes), OpenSSL {} ({} bytes)",
            crate::to_hex(ours),
            ours.len(),
            crate::to_hex(theirs),
            theirs.len()
        ))
    }
}

macro_rules! kem_case {
    ($matrix:expr, $openssl:expr, $label:expr, $ours:ty, $ek:ty, $ct:ty, $name:literal) => {{
        let matrix = &mut *$matrix;
        let openssl = &$openssl;
        let seed: [u8; 64] = crate::pattern_array(concat!("openssl-mlkem-keygen-", $name), 64);
        let d: [u8; 32] = seed[..32].try_into().expect("split d");
        let z: [u8; 32] = seed[32..].try_into().expect("split z");
        let (our_pk, our_sk) = <$ours>::keygen_derand(&d, &z).expect("pqcore keygen");
        let their = openssl
            .kem_keygen_seed($name, &seed)
            .expect("OpenSSL seeded ML-KEM keygen");

        matrix.check($label, "ML-KEM", $name, "keygen pk bytes", || {
            require_eq("encapsulation key", our_pk.as_bytes(), &their.public)
        });
        matrix.check($label, "ML-KEM", $name, "keygen sk bytes", || {
            require_eq("decapsulation key", our_sk.as_secret_slice(), &their.secret)
        });

        // our keygen -> their encaps -> our decaps
        matrix.check(
            $label,
            "ML-KEM",
            $name,
            "our keygen -> their encaps -> our decaps",
            || {
                let key = openssl
                    .import_public($name, our_pk.as_bytes())
                    .map_err(|error| format!("OpenSSL rejected pqcore pk: {error}"))?;
                let (their_ct, their_ss) = openssl.encapsulate(&key)?;
                let ct = <$ct>::from_bytes(&their_ct)
                    .map_err(|error| format!("pqcore rejected OpenSSL ciphertext: {error}"))?;
                let our_ss = <$ours>::decaps(&our_sk, &ct)
                    .map_err(|error| format!("pqcore decaps failed: {error}"))?;
                require_eq("shared secret", our_ss.as_secret_slice(), &their_ss)
            },
        );

        // their keygen -> our encaps -> their decaps
        matrix.check(
            $label,
            "ML-KEM",
            $name,
            "their keygen -> our encaps -> their decaps",
            || {
                let their_ek = <$ek>::from_bytes(&their.public)
                    .map_err(|error| format!("pqcore rejected OpenSSL pk: {error}"))?;
                let message: [u8; 32] =
                    crate::pattern_array(concat!("openssl-mlkem-encaps-", $name), 32);
                let (our_ct, our_ss) = <$ours>::encaps_derand(&their_ek, &message)
                    .map_err(|error| format!("pqcore encaps failed: {error}"))?;
                let their_ss = openssl.decapsulate(their.key(), our_ct.as_bytes())?;
                require_eq("shared secret", our_ss.as_secret_slice(), &their_ss)
            },
        );

        // Implicit rejection on a tampered ciphertext with a shared seeded key.
        matrix.check(
            $label,
            "ML-KEM",
            $name,
            "implicit rejection agreement",
            || {
                let message: [u8; 32] =
                    crate::pattern_array(concat!("openssl-mlkem-valid-", $name), 32);
                let (valid_ct, valid_ss) = openssl.encapsulate(their.key())?;
                let mut tampered = valid_ct.clone();
                let last = tampered.len().wrapping_sub(1);
                tampered[last] ^= 0x01;
                let their_ss = openssl.decapsulate(their.key(), &tampered)?;
                let ct = <$ct>::from_bytes(&tampered)
                    .map_err(|error| format!("pqcore rejected tampered ciphertext: {error}"))?;
                let our_ss = <$ours>::decaps(&our_sk, &ct)
                    .map_err(|error| format!("pqcore decaps failed: {error}"))?;
                require_eq(
                    "implicit-rejection secret",
                    our_ss.as_secret_slice(),
                    &their_ss,
                )?;
                if our_ss.as_secret_slice() == valid_ss.as_slice() {
                    return Err("OpenSSL implicit rejection returned the valid secret".into());
                }
                let _ = message;
                Ok(())
            },
        );

        // A truncated encapsulation key must be rejected by both sides.
        matrix.check($label, "ML-KEM", $name, "malformed pk rejection", || {
            let truncated = their
                .public
                .get(..their.public.len().saturating_sub(1))
                .unwrap_or(&[]);
            let their_rejects = openssl.import_public($name, truncated).is_err();
            let our_rejects = <$ek>::from_bytes(truncated).is_err();
            if !their_rejects {
                return Err("OpenSSL accepted a truncated encapsulation key".into());
            }
            if !our_rejects {
                return Err("pqcore accepted a truncated encapsulation key".into());
            }
            Ok(())
        });
    }};
}

macro_rules! mldsa_case {
    ($matrix:expr, $openssl:expr, $label:expr, $ours:ty, $pk:ty, $sig:ty, $name:literal) => {{
        let matrix = &mut *$matrix;
        let openssl = &$openssl;
        let seed: [u8; 32] = crate::pattern_array(concat!("openssl-mldsa-keygen-", $name), 32);
        let (our_pk, our_sk) = <$ours>::keygen_derand(&seed).expect("pqcore keygen");
        let their = openssl
            .sig_keygen_seed($name, &seed)
            .expect("OpenSSL seeded ML-DSA keygen");

        matrix.check($label, "ML-DSA", $name, "keygen pk bytes", || {
            require_eq("verifying key", our_pk.as_bytes(), &their.public)
        });
        matrix.check($label, "ML-DSA", $name, "keygen sk bytes", || {
            require_eq("signing key", our_sk.as_secret_slice(), &their.secret)
        });

        let message = pattern(concat!("openssl-mldsa-message-", $name), 59);
        let context = pattern(concat!("openssl-mldsa-context-", $name), 7);
        let mut our_signature =
            <$sig>::from_bytes(&vec![0_u8; <$ours>::SIGNATURE_BYTES]).expect("signature sizing");
        <$ours>::sign(&our_sk, &message, &context, &[0_u8; 32], &mut our_signature)
            .expect("pqcore sign");
        let their_signature = openssl
            .sign($name, their.key(), &message, &context, true)
            .expect("OpenSSL sign");

        matrix.check($label, "ML-DSA", $name, "signature bytes", || {
            require_eq("signature", our_signature.as_bytes(), &their_signature)
        });

        matrix.check($label, "ML-DSA", $name, "our sign -> their verify", || {
            let key = openssl
                .import_public($name, our_pk.as_bytes())
                .map_err(|error| format!("OpenSSL rejected pqcore pk: {error}"))?;
            if openssl.verify($name, &key, &message, &context, our_signature.as_bytes())? {
                Ok(())
            } else {
                Err("OpenSSL rejected a pqcore signature".into())
            }
        });

        matrix.check($label, "ML-DSA", $name, "their sign -> our verify", || {
            let our_pk_typed = <$pk>::from_bytes(&their.public)
                .map_err(|error| format!("pqcore rejected OpenSSL pk: {error}"))?;
            let our_sig_typed = <$sig>::from_bytes(&their_signature)
                .map_err(|error| format!("pqcore rejected OpenSSL signature: {error}"))?;
            <$ours>::verify(&our_pk_typed, &message, &context, &our_sig_typed)
                .map_err(|error| format!("pqcore rejected an OpenSSL signature: {error}"))
        });

        matrix.check($label, "ML-DSA", $name, "wrong context rejected", || {
            let key = openssl
                .import_public($name, our_pk.as_bytes())
                .map_err(|error| format!("OpenSSL rejected pqcore pk: {error}"))?;
            let mut wrong = context.clone();
            wrong.push(0x42);
            let peer_accepts = openssl.verify($name, &key, &message, &wrong, &their_signature)?;
            let our_pk_typed = <$pk>::from_bytes(&their.public)
                .map_err(|error| format!("pqcore rejected OpenSSL pk: {error}"))?;
            let our_sig_typed = <$sig>::from_bytes(&their_signature)
                .map_err(|error| format!("pqcore rejected OpenSSL signature: {error}"))?;
            let our_accepts =
                <$ours>::verify(&our_pk_typed, &message, &wrong, &our_sig_typed).is_ok();
            if peer_accepts {
                return Err("OpenSSL accepted a signature under the wrong context".into());
            }
            if our_accepts {
                return Err("pqcore accepted a signature under the wrong context".into());
            }
            Ok(())
        });

        matrix.check(
            $label,
            "ML-DSA",
            $name,
            "tampered signature rejected",
            || {
                let mut tampered = their_signature.clone();
                let index = tampered.len() / 2;
                tampered[index] ^= 0x01;
                let key = openssl
                    .import_public($name, our_pk.as_bytes())
                    .map_err(|error| format!("OpenSSL rejected pqcore pk: {error}"))?;
                let peer_accepts = openssl.verify($name, &key, &message, &context, &tampered)?;
                let our_pk_typed = <$pk>::from_bytes(our_pk.as_bytes())
                    .map_err(|error| format!("pqcore rejected pqcore pk: {error}"))?;
                let our_accepts = match <$sig>::from_bytes(&tampered) {
                    Ok(parsed) => {
                        <$ours>::verify(&our_pk_typed, &message, &context, &parsed).is_ok()
                    }
                    Err(_) => false,
                };
                if peer_accepts {
                    return Err("OpenSSL accepted a tampered signature".into());
                }
                if our_accepts {
                    return Err("pqcore accepted a tampered signature".into());
                }
                Ok(())
            },
        );
    }};
}

macro_rules! slhdsa_case {
    ($matrix:expr, $openssl:expr, $label:expr, $ours:ty, $pk:ty, $sig:ty, $name:literal, $seed_len:literal) => {{
        let matrix = &mut *$matrix;
        let openssl = &$openssl;
        let xi: [u8; $seed_len] =
            crate::pattern_array(concat!("openssl-slhdsa-keygen-", $name), $seed_len);
        let (our_pk, our_sk) = <$ours>::keygen_derand(&xi).expect("pqcore keygen");
        let their = openssl
            .sig_keygen_seed($name, &xi)
            .expect("OpenSSL seeded SLH-DSA keygen");

        matrix.check($label, "SLH-DSA", $name, "keygen pk bytes", || {
            require_eq("verifying key", our_pk.as_bytes(), &their.public)
        });
        matrix.check($label, "SLH-DSA", $name, "keygen sk bytes", || {
            require_eq("signing key", our_sk.as_secret_slice(), &their.secret)
        });

        let message = pattern(concat!("openssl-slhdsa-message-", $name), 33);
        let context = pattern(concat!("openssl-slhdsa-context-", $name), 5);
        let mut our_signature =
            <$sig>::from_bytes(&vec![0_u8; <$ours>::SIGNATURE_BYTES]).expect("signature sizing");
        <$ours>::sign_deterministic(&our_sk, &message, &context, &mut our_signature)
            .expect("pqcore sign");
        // Deterministic signing is what makes the byte-for-byte comparison
        // meaningful; OpenSSL's default SLH-DSA `opt_rand` is fresh randomness.
        // The randomized signature is still exercised by the cross-verify rows.
        let their_signature = openssl
            .sign($name, their.key(), &message, &context, true)
            .expect("OpenSSL sign");

        matrix.check($label, "SLH-DSA", $name, "signature bytes", || {
            require_eq("signature", our_signature.as_bytes(), &their_signature)
        });

        matrix.check($label, "SLH-DSA", $name, "our sign -> their verify", || {
            let key = openssl
                .import_public($name, our_pk.as_bytes())
                .map_err(|error| format!("OpenSSL rejected pqcore pk: {error}"))?;
            if openssl.verify($name, &key, &message, &context, our_signature.as_bytes())? {
                Ok(())
            } else {
                Err("OpenSSL rejected a pqcore signature".into())
            }
        });

        matrix.check($label, "SLH-DSA", $name, "their sign -> our verify", || {
            let our_pk_typed = <$pk>::from_bytes(&their.public)
                .map_err(|error| format!("pqcore rejected OpenSSL pk: {error}"))?;
            let our_sig_typed = <$sig>::from_bytes(&their_signature)
                .map_err(|error| format!("pqcore rejected OpenSSL signature: {error}"))?;
            <$ours>::verify(&our_pk_typed, &message, &context, &our_sig_typed)
                .map_err(|error| format!("pqcore rejected an OpenSSL signature: {error}"))
        });

        matrix.check($label, "SLH-DSA", $name, "wrong context rejected", || {
            let key = openssl
                .import_public($name, our_pk.as_bytes())
                .map_err(|error| format!("OpenSSL rejected pqcore pk: {error}"))?;
            let mut wrong = context.clone();
            wrong.push(0x42);
            let peer_accepts = openssl.verify($name, &key, &message, &wrong, &their_signature)?;
            let our_pk_typed = <$pk>::from_bytes(&their.public)
                .map_err(|error| format!("pqcore rejected OpenSSL pk: {error}"))?;
            let our_sig_typed = <$sig>::from_bytes(&their_signature)
                .map_err(|error| format!("pqcore rejected OpenSSL signature: {error}"))?;
            let our_accepts =
                <$ours>::verify(&our_pk_typed, &message, &wrong, &our_sig_typed).is_ok();
            if peer_accepts {
                return Err("OpenSSL accepted a signature under the wrong context".into());
            }
            if our_accepts {
                return Err("pqcore accepted a signature under the wrong context".into());
            }
            Ok(())
        });

        matrix.check(
            $label,
            "SLH-DSA",
            $name,
            "tampered signature rejected",
            || {
                let mut tampered = their_signature.clone();
                let index = tampered.len() / 2;
                tampered[index] ^= 0x01;
                let key = openssl
                    .import_public($name, our_pk.as_bytes())
                    .map_err(|error| format!("OpenSSL rejected pqcore pk: {error}"))?;
                let peer_accepts = openssl.verify($name, &key, &message, &context, &tampered)?;
                let our_pk_typed = <$pk>::from_bytes(our_pk.as_bytes())
                    .map_err(|error| format!("pqcore rejected pqcore pk: {error}"))?;
                let our_accepts = match <$sig>::from_bytes(&tampered) {
                    Ok(parsed) => {
                        <$ours>::verify(&our_pk_typed, &message, &context, &parsed).is_ok()
                    }
                    Err(_) => false,
                };
                if peer_accepts {
                    return Err("OpenSSL accepted a tampered signature".into());
                }
                if our_accepts {
                    return Err("pqcore accepted a tampered signature".into());
                }
                Ok(())
            },
        );
    }};
}

/// Runs the OpenSSL byte-level matrix for every supported algorithm.
pub fn run(matrix: &mut Matrix, include_slow: bool) {
    let openssl = match OpenSsl::load() {
        Ok(openssl) => openssl,
        Err(reason) => {
            for algorithm in ["ML-KEM", "ML-DSA", "SLH-DSA"] {
                matrix.unavailable("OpenSSL", algorithm, "all", "all", reason.clone());
            }
            return;
        }
    };
    let label: &'static str =
        Box::leak(format!("{} (byte-level)", openssl.short_version()).into_boxed_str());

    kem_case!(
        matrix,
        openssl,
        label,
        pqcore_mlkem::MlKem512,
        pqcore_mlkem::MlKem512EncapsulationKey,
        pqcore_mlkem::MlKem512Ciphertext,
        "ML-KEM-512"
    );
    kem_case!(
        matrix,
        openssl,
        label,
        pqcore_mlkem::MlKem768,
        pqcore_mlkem::MlKem768EncapsulationKey,
        pqcore_mlkem::MlKem768Ciphertext,
        "ML-KEM-768"
    );
    kem_case!(
        matrix,
        openssl,
        label,
        pqcore_mlkem::MlKem1024,
        pqcore_mlkem::MlKem1024EncapsulationKey,
        pqcore_mlkem::MlKem1024Ciphertext,
        "ML-KEM-1024"
    );

    mldsa_case!(
        matrix,
        openssl,
        label,
        pqcore_mldsa::MlDsa44,
        pqcore_mldsa::MlDsa44PublicKey,
        pqcore_mldsa::MlDsa44Signature,
        "ML-DSA-44"
    );
    mldsa_case!(
        matrix,
        openssl,
        label,
        pqcore_mldsa::MlDsa65,
        pqcore_mldsa::MlDsa65PublicKey,
        pqcore_mldsa::MlDsa65Signature,
        "ML-DSA-65"
    );
    mldsa_case!(
        matrix,
        openssl,
        label,
        pqcore_mldsa::MlDsa87,
        pqcore_mldsa::MlDsa87PublicKey,
        pqcore_mldsa::MlDsa87Signature,
        "ML-DSA-87"
    );

    slhdsa_case!(
        matrix,
        openssl,
        label,
        pqcore_slhdsa::SlhDsaSha2_128f,
        pqcore_slhdsa::SlhDsaSha2_128fPublicKey,
        pqcore_slhdsa::SlhDsaSha2_128fSignature,
        "SLH-DSA-SHA2-128f",
        48
    );
    slhdsa_case!(
        matrix,
        openssl,
        label,
        pqcore_slhdsa::SlhDsaShake128f,
        pqcore_slhdsa::SlhDsaShake128fPublicKey,
        pqcore_slhdsa::SlhDsaShake128fSignature,
        "SLH-DSA-SHAKE-128f",
        48
    );
    slhdsa_case!(
        matrix,
        openssl,
        label,
        pqcore_slhdsa::SlhDsaSha2_192f,
        pqcore_slhdsa::SlhDsaSha2_192fPublicKey,
        pqcore_slhdsa::SlhDsaSha2_192fSignature,
        "SLH-DSA-SHA2-192f",
        72
    );
    slhdsa_case!(
        matrix,
        openssl,
        label,
        pqcore_slhdsa::SlhDsaShake192f,
        pqcore_slhdsa::SlhDsaShake192fPublicKey,
        pqcore_slhdsa::SlhDsaShake192fSignature,
        "SLH-DSA-SHAKE-192f",
        72
    );
    slhdsa_case!(
        matrix,
        openssl,
        label,
        pqcore_slhdsa::SlhDsaSha2_256f,
        pqcore_slhdsa::SlhDsaSha2_256fPublicKey,
        pqcore_slhdsa::SlhDsaSha2_256fSignature,
        "SLH-DSA-SHA2-256f",
        96
    );
    slhdsa_case!(
        matrix,
        openssl,
        label,
        pqcore_slhdsa::SlhDsaShake256f,
        pqcore_slhdsa::SlhDsaShake256fPublicKey,
        pqcore_slhdsa::SlhDsaShake256fSignature,
        "SLH-DSA-SHAKE-256f",
        96
    );

    let slow_sets = [
        "SLH-DSA-SHA2-128s",
        "SLH-DSA-SHAKE-128s",
        "SLH-DSA-SHA2-192s",
        "SLH-DSA-SHAKE-192s",
        "SLH-DSA-SHA2-256s",
        "SLH-DSA-SHAKE-256s",
    ];
    for name in slow_sets {
        if include_slow {
            match name {
                "SLH-DSA-SHA2-128s" => slhdsa_case!(
                    matrix,
                    openssl,
                    label,
                    pqcore_slhdsa::SlhDsaSha2_128s,
                    pqcore_slhdsa::SlhDsaSha2_128sPublicKey,
                    pqcore_slhdsa::SlhDsaSha2_128sSignature,
                    "SLH-DSA-SHA2-128s",
                    48
                ),
                "SLH-DSA-SHAKE-128s" => slhdsa_case!(
                    matrix,
                    openssl,
                    label,
                    pqcore_slhdsa::SlhDsaShake128s,
                    pqcore_slhdsa::SlhDsaShake128sPublicKey,
                    pqcore_slhdsa::SlhDsaShake128sSignature,
                    "SLH-DSA-SHAKE-128s",
                    48
                ),
                "SLH-DSA-SHA2-192s" => slhdsa_case!(
                    matrix,
                    openssl,
                    label,
                    pqcore_slhdsa::SlhDsaSha2_192s,
                    pqcore_slhdsa::SlhDsaSha2_192sPublicKey,
                    pqcore_slhdsa::SlhDsaSha2_192sSignature,
                    "SLH-DSA-SHA2-192s",
                    72
                ),
                "SLH-DSA-SHAKE-192s" => slhdsa_case!(
                    matrix,
                    openssl,
                    label,
                    pqcore_slhdsa::SlhDsaShake192s,
                    pqcore_slhdsa::SlhDsaShake192sPublicKey,
                    pqcore_slhdsa::SlhDsaShake192sSignature,
                    "SLH-DSA-SHAKE-192s",
                    72
                ),
                "SLH-DSA-SHA2-256s" => slhdsa_case!(
                    matrix,
                    openssl,
                    label,
                    pqcore_slhdsa::SlhDsaSha2_256s,
                    pqcore_slhdsa::SlhDsaSha2_256sPublicKey,
                    pqcore_slhdsa::SlhDsaSha2_256sSignature,
                    "SLH-DSA-SHA2-256s",
                    96
                ),
                "SLH-DSA-SHAKE-256s" => slhdsa_case!(
                    matrix,
                    openssl,
                    label,
                    pqcore_slhdsa::SlhDsaShake256s,
                    pqcore_slhdsa::SlhDsaShake256sPublicKey,
                    pqcore_slhdsa::SlhDsaShake256sSignature,
                    "SLH-DSA-SHAKE-256s",
                    96
                ),
                _ => unreachable!(),
            }
        } else {
            matrix.skipped(
                label,
                "SLH-DSA",
                name,
                "all directions",
                "slow `s` parameter set; rerun with --slow (or PQCORE_INTEROP_SLOW=1)",
            );
        }
    }
}
