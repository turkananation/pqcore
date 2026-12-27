//! End-to-end ACVP cases through the SLH-DSA hardware adapter.
//!
//! Executes every checked-in case for the complete parameter sets
//! SLH-DSA-SHA2-128f and SLH-DSA-SHAKE-128f (20 keyGen, 104 sigGen, 84
//! sigVer) from `testdata/slhdsa/acvp_backend.txt` and byte-compares every
//! value. Release mode is recommended.

use std::fs;

use pqcore_hw_backend::slhdsa::{HwSlhDsaKernel, SoftwareSlhDsaAccelerator};
use pqcore_secret::SecretBytes;
use pqcore_slhdsa::kernel::SlhDsaKernel;
use pqcore_slhdsa::{PreHash, PublicKey, SignatureBytes, SlhDsaSha2_128f, SlhDsaShake128f};
use pqcore_types::{Error, Result};

const CORPUS: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../../testdata/slhdsa/acvp_backend.txt"
);
const DETAIL_FIELD: u32 = 0x0801;
const DETAIL_HEX: u32 = 0x0802;

type Bytes = Vec<u8>;
type Record = std::collections::BTreeMap<String, String>;

fn secret_key<const N: usize>(sk: &[u8]) -> Result<SecretBytes<N>> {
    Ok(SecretBytes::from_array(
        sk.try_into()
            .map_err(|_| Error::invalid_length(DETAIL_FIELD))?,
    ))
}

fn randomizer<const N: usize>(value: Option<&[u8]>, secret: &[u8]) -> Result<[u8; N]> {
    match value {
        Some(value) => value
            .try_into()
            .map_err(|_| Error::invalid_length(DETAIL_FIELD)),
        None => secret
            .get(N.wrapping_mul(2)..N.wrapping_mul(3))
            .and_then(|value| value.try_into().ok())
            .ok_or(Error::invalid_length(DETAIL_FIELD)),
    }
}

#[derive(Clone, Copy)]
enum Interface {
    Internal,
    Pure,
    PreHash(PreHash),
}

trait Level {
    fn keygen<K: SlhDsaKernel>(kernel: &K, xi: &[u8]) -> Result<(Bytes, Bytes)>;
    fn sign<K: SlhDsaKernel>(
        kernel: &K,
        sk: &[u8],
        message: &[u8],
        context: &[u8],
        interface: Interface,
        opt_rand: Option<&[u8]>,
    ) -> Result<Bytes>;
    fn verify<K: SlhDsaKernel>(
        kernel: &K,
        pk: &[u8],
        message: &[u8],
        context: &[u8],
        interface: Interface,
        signature: &[u8],
    ) -> Result<()>;
}

macro_rules! level {
    ($type:ident, $n:expr, $pk:expr, $sk:expr, $sig:expr, $seed:expr) => {
        impl Level for $type {
            fn keygen<K: SlhDsaKernel>(kernel: &K, xi: &[u8]) -> Result<(Bytes, Bytes)> {
                let xi: [u8; $seed] = xi
                    .try_into()
                    .map_err(|_| Error::invalid_length(DETAIL_FIELD))?;
                let (public_key, secret_key) = <$type>::keygen_derand_with_kernel(kernel, &xi)?;
                Ok((
                    public_key.as_bytes().to_vec(),
                    secret_key.as_secret_slice().to_vec(),
                ))
            }

            fn sign<K: SlhDsaKernel>(
                kernel: &K,
                sk: &[u8],
                message: &[u8],
                context: &[u8],
                interface: Interface,
                opt_rand: Option<&[u8]>,
            ) -> Result<Bytes> {
                let secret = secret_key::<$sk>(sk)?;
                let mut signature = SignatureBytes::<$sig>::zeroed();
                match interface {
                    Interface::Internal => {
                        let randomizer = randomizer::<$n>(opt_rand, secret.as_secret_slice())?;
                        <$type>::sign_internal_with_kernel(
                            kernel,
                            &secret,
                            message,
                            &randomizer,
                            &mut signature,
                        )?;
                    }
                    Interface::Pure => match opt_rand {
                        Some(value) => <$type>::sign_with_kernel(
                            kernel,
                            &secret,
                            message,
                            context,
                            &randomizer::<$n>(Some(value), secret.as_secret_slice())?,
                            &mut signature,
                        )?,
                        None => <$type>::sign_deterministic_with_kernel(
                            kernel,
                            &secret,
                            message,
                            context,
                            &mut signature,
                        )?,
                    },
                    Interface::PreHash(prehash) => match opt_rand {
                        // ACVP vectors intentionally exercise weak pre-hash/category
                        // combinations; use the non-production entry point.
                        Some(value) => <$type>::hash_sign_allow_weak_prehash_with_kernel(
                            kernel,
                            &secret,
                            message,
                            context,
                            prehash,
                            &randomizer::<$n>(Some(value), secret.as_secret_slice())?,
                            &mut signature,
                        )?,
                        None => <$type>::hash_sign_deterministic_allow_weak_prehash_with_kernel(
                            kernel,
                            &secret,
                            message,
                            context,
                            prehash,
                            &mut signature,
                        )?,
                    },
                }
                Ok(signature.as_bytes().to_vec())
            }

            fn verify<K: SlhDsaKernel>(
                kernel: &K,
                pk: &[u8],
                message: &[u8],
                context: &[u8],
                interface: Interface,
                signature: &[u8],
            ) -> Result<()> {
                let public_key = PublicKey::<$pk>::from_bytes(pk)?;
                let signature = SignatureBytes::<$sig>::from_bytes(signature)?;
                match interface {
                    Interface::Internal => <$type>::verify_internal_with_kernel(
                        kernel,
                        &public_key,
                        message,
                        &signature,
                    ),
                    Interface::Pure => <$type>::verify_with_kernel(
                        kernel,
                        &public_key,
                        message,
                        context,
                        &signature,
                    ),
                    Interface::PreHash(prehash) => {
                        <$type>::hash_verify_allow_weak_prehash_with_kernel(
                            kernel,
                            &public_key,
                            message,
                            context,
                            prehash,
                            &signature,
                        )
                    }
                }
            }
        }
    };
}

level!(SlhDsaSha2_128f, 16, 32, 64, 17088, 48);
level!(SlhDsaShake128f, 16, 32, 64, 17088, 48);

fn field<'a>(record: &'a Record, key: &str) -> Result<&'a str> {
    record
        .get(key)
        .map(String::as_str)
        .ok_or(Error::invalid_argument(DETAIL_FIELD))
}

fn optional<'a>(record: &'a Record, key: &str) -> Option<&'a str> {
    record.get(key).map(String::as_str)
}

fn hex_decode(text: &str) -> Result<Bytes> {
    if !text.len().is_multiple_of(2) {
        return Err(Error::invalid_argument(DETAIL_HEX));
    }
    let mut out = Bytes::new();
    for pair in text.as_bytes().as_chunks::<2>().0 {
        let pair = core::str::from_utf8(pair).map_err(|_| Error::invalid_argument(DETAIL_HEX))?;
        out.push(u8::from_str_radix(pair, 16).map_err(|_| Error::invalid_argument(DETAIL_HEX))?);
    }
    Ok(out)
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::new();
    for byte in bytes {
        out.push_str(&format!("{byte:02X}"));
    }
    out
}

fn prehash(name: &str) -> Result<PreHash> {
    match name {
        "SHA2-224" => Ok(PreHash::Sha224),
        "SHA2-256" => Ok(PreHash::Sha256),
        "SHA2-384" => Ok(PreHash::Sha384),
        "SHA2-512" => Ok(PreHash::Sha512),
        "SHA2-512/224" => Ok(PreHash::Sha512_224),
        "SHA2-512/256" => Ok(PreHash::Sha512_256),
        "SHA3-224" => Ok(PreHash::Sha3_224),
        "SHA3-256" => Ok(PreHash::Sha3_256),
        "SHA3-384" => Ok(PreHash::Sha3_384),
        "SHA3-512" => Ok(PreHash::Sha3_512),
        "SHAKE-128" => Ok(PreHash::Shake128),
        "SHAKE-256" => Ok(PreHash::Shake256),
        _ => Err(Error::invalid_argument(DETAIL_FIELD)),
    }
}

fn interface(record: &Record) -> Result<Interface> {
    match field(record, "interface")? {
        "internal" => Ok(Interface::Internal),
        "external" => match field(record, "preHash")? {
            "pure" => Ok(Interface::Pure),
            "preHash" => Ok(Interface::PreHash(prehash(field(record, "hashAlg")?)?)),
            _ => Err(Error::invalid_argument(DETAIL_FIELD)),
        },
        _ => Err(Error::invalid_argument(DETAIL_FIELD)),
    }
}

fn opt_rand(record: &Record) -> Result<Option<Bytes>> {
    match optional(record, "additionalRandomness") {
        Some(text) => Ok(Some(hex_decode(text)?)),
        None => Ok(None),
    }
}

fn dispatch<P: Level, K: SlhDsaKernel>(kernel: &K, record: &Record) -> Result<()> {
    match field(record, "op")? {
        "keyGen" => {
            let mut xi = Bytes::new();
            xi.extend_from_slice(&hex_decode(field(record, "skSeed")?)?);
            xi.extend_from_slice(&hex_decode(field(record, "skPrf")?)?);
            xi.extend_from_slice(&hex_decode(field(record, "pkSeed")?)?);
            let (public_key, secret_key) = P::keygen(kernel, &xi)?;
            assert_eq!(hex_encode(&public_key), field(record, "pk")?);
            assert_eq!(hex_encode(&secret_key), field(record, "sk")?);
            Ok(())
        }
        "sigGen" => {
            let signature = P::sign(
                kernel,
                &hex_decode(field(record, "sk")?)?,
                &hex_decode(field(record, "message")?)?,
                &hex_decode(optional(record, "context").unwrap_or(""))?,
                interface(record)?,
                opt_rand(record)?.as_deref(),
            )?;
            assert_eq!(hex_encode(&signature), field(record, "signature")?);
            Ok(())
        }
        "sigVer" => {
            let expected = field(record, "testPassed")? == "1";
            let actual = P::verify(
                kernel,
                &hex_decode(field(record, "pk")?)?,
                &hex_decode(field(record, "message")?)?,
                &hex_decode(optional(record, "context").unwrap_or(""))?,
                interface(record)?,
                &hex_decode(field(record, "signature")?)?,
            );
            assert_eq!(actual.is_ok(), expected);
            Ok(())
        }
        _ => Err(Error::invalid_argument(DETAIL_FIELD)),
    }
}

fn run<K: SlhDsaKernel>(kernel: &K) -> Result<()> {
    let text = fs::read_to_string(CORPUS).map_err(|_| Error::internal(DETAIL_FIELD))?;
    let mut executed = 0_usize;
    for record in records(&text) {
        match field(&record, "set")? {
            "SLH-DSA-SHA2-128f" => dispatch::<SlhDsaSha2_128f, K>(kernel, &record)?,
            "SLH-DSA-SHAKE-128f" => dispatch::<SlhDsaShake128f, K>(kernel, &record)?,
            _ => return Err(Error::invalid_argument(DETAIL_FIELD)),
        }
        executed = executed.wrapping_add(1);
    }
    assert_eq!(executed, 208);
    Ok(())
}

fn records(text: &str) -> Vec<Record> {
    let mut out = Vec::new();
    let mut current = Record::new();
    for line in text.lines() {
        if line.starts_with('#') {
            continue;
        }
        if line.is_empty() || line == "[case]" {
            if !current.is_empty() {
                out.push(core::mem::take(&mut current));
            }
            continue;
        }
        if let Some((key, value)) = line.split_once(" = ") {
            current.insert(key.to_owned(), value.to_owned());
        }
    }
    if !current.is_empty() {
        out.push(current);
    }
    out
}

#[test]
fn acvp_backend_corpus_matches() -> Result<()> {
    run(&HwSlhDsaKernel::new(SoftwareSlhDsaAccelerator::new()))
}
