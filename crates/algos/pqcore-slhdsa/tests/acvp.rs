//! NIST ACVP SLH-DSA smoke tests over the checked-in corpus subset.
//!
//! The corpus in `testdata/slhdsa/acvp_smoke.txt` is extracted from the NIST
//! ACVP-Server sample vectors (see `testdata/slhdsa/README.md`). It is not a
//! NIST ACVP session transcript and is not validation evidence.

use std::collections::BTreeMap;
use std::fs;

use pqcore_secret::SecretBytes;
use pqcore_slhdsa::{
    PreHash, PublicKey, SignatureBytes, SlhDsaSha2_128f, SlhDsaSha2_128s, SlhDsaSha2_192f,
    SlhDsaSha2_192s, SlhDsaSha2_256f, SlhDsaSha2_256s, SlhDsaShake128f, SlhDsaShake128s,
    SlhDsaShake192f, SlhDsaShake192s, SlhDsaShake256f, SlhDsaShake256s,
};
use pqcore_types::{Error, Result};

const CORPUS: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../../testdata/slhdsa/acvp_smoke.txt"
);
const DETAIL_FIELD: u32 = 0x0A01;
const DETAIL_HEX: u32 = 0x0A02;

type Bytes = Vec<u8>;
type Record = BTreeMap<String, String>;

#[derive(Clone, Copy)]
enum Interface {
    Internal,
    Pure,
    PreHash(PreHash),
}

trait Level {
    fn keygen(xi: &[u8]) -> Result<(Bytes, Bytes)>;
    fn sign(
        sk: &[u8],
        message: &[u8],
        context: &[u8],
        interface: Interface,
        opt_rand: Option<&[u8]>,
    ) -> Result<Bytes>;
    fn verify(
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
            fn keygen(xi: &[u8]) -> Result<(Bytes, Bytes)> {
                let xi: [u8; $seed] = xi
                    .try_into()
                    .map_err(|_| Error::invalid_length(DETAIL_FIELD))?;
                let (public_key, secret_key) = <$type>::keygen_derand(&xi)?;
                Ok((
                    public_key.as_bytes().to_vec(),
                    secret_key.as_secret_slice().to_vec(),
                ))
            }

            fn sign(
                sk: &[u8],
                message: &[u8],
                context: &[u8],
                interface: Interface,
                opt_rand: Option<&[u8]>,
            ) -> Result<Bytes> {
                let n: usize = $n;
                let secret = SecretBytes::<$sk>::from_array(
                    sk.try_into()
                        .map_err(|_| Error::invalid_length(DETAIL_FIELD))?,
                );
                let mut signature = SignatureBytes::<$sig>::zeroed();
                match interface {
                    Interface::Internal => {
                        let randomizer: [u8; $n] = match opt_rand {
                            Some(value) => value
                                .try_into()
                                .map_err(|_| Error::invalid_length(DETAIL_FIELD))?,
                            None => secret
                                .as_secret_slice()
                                .get(n.wrapping_mul(2)..n.wrapping_mul(3))
                                .and_then(|value| value.try_into().ok())
                                .ok_or(Error::invalid_length(DETAIL_FIELD))?,
                        };
                        <$type>::sign_internal(&secret, message, &randomizer, &mut signature)?;
                    }
                    Interface::Pure => match opt_rand {
                        Some(value) => <$type>::sign(
                            &secret,
                            message,
                            context,
                            &value
                                .try_into()
                                .map_err(|_| Error::invalid_length(DETAIL_FIELD))?,
                            &mut signature,
                        )?,
                        None => {
                            <$type>::sign_deterministic(&secret, message, context, &mut signature)?
                        }
                    },
                    Interface::PreHash(prehash) => match opt_rand {
                        // ACVP vectors intentionally exercise weak pre-hash/category
                        // combinations; use the explicit non-production entry point.
                        Some(value) => <$type>::hash_sign_allow_weak_prehash(
                            &secret,
                            message,
                            context,
                            prehash,
                            &value
                                .try_into()
                                .map_err(|_| Error::invalid_length(DETAIL_FIELD))?,
                            &mut signature,
                        )?,
                        None => <$type>::hash_sign_deterministic_allow_weak_prehash(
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

            fn verify(
                pk: &[u8],
                message: &[u8],
                context: &[u8],
                interface: Interface,
                signature: &[u8],
            ) -> Result<()> {
                let public_key = PublicKey::<$pk>::from_bytes(pk)?;
                let signature = SignatureBytes::<$sig>::from_bytes(signature)?;
                match interface {
                    Interface::Internal => {
                        <$type>::verify_internal(&public_key, message, &signature)
                    }
                    Interface::Pure => <$type>::verify(&public_key, message, context, &signature),
                    Interface::PreHash(prehash) => <$type>::hash_verify_allow_weak_prehash(
                        &public_key,
                        message,
                        context,
                        prehash,
                        &signature,
                    ),
                }
            }
        }
    };
}

level!(SlhDsaSha2_128s, 16, 32, 64, 7856, 48);
level!(SlhDsaSha2_128f, 16, 32, 64, 17088, 48);
level!(SlhDsaSha2_192s, 24, 48, 96, 16224, 72);
level!(SlhDsaSha2_192f, 24, 48, 96, 35664, 72);
level!(SlhDsaSha2_256s, 32, 64, 128, 29792, 96);
level!(SlhDsaSha2_256f, 32, 64, 128, 49856, 96);
level!(SlhDsaShake128s, 16, 32, 64, 7856, 48);
level!(SlhDsaShake128f, 16, 32, 64, 17088, 48);
level!(SlhDsaShake192s, 24, 48, 96, 16224, 72);
level!(SlhDsaShake192f, 24, 48, 96, 35664, 72);
level!(SlhDsaShake256s, 32, 64, 128, 29792, 96);
level!(SlhDsaShake256f, 32, 64, 128, 49856, 96);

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

fn context(record: &Record) -> Result<Bytes> {
    match optional(record, "context") {
        Some(text) => hex_decode(text),
        None => Ok(Bytes::new()),
    }
}

fn opt_rand(record: &Record) -> Result<Option<Bytes>> {
    match optional(record, "additionalRandomness") {
        Some(text) => Ok(Some(hex_decode(text)?)),
        None => Ok(None),
    }
}

fn run<P: Level>(record: &Record) -> Result<()> {
    match field(record, "op")? {
        "keyGen" => {
            let mut xi = Bytes::new();
            xi.extend_from_slice(&hex_decode(field(record, "skSeed")?)?);
            xi.extend_from_slice(&hex_decode(field(record, "skPrf")?)?);
            xi.extend_from_slice(&hex_decode(field(record, "pkSeed")?)?);
            let (public_key, secret_key) = P::keygen(&xi)?;
            assert_eq!(hex_encode(&public_key), field(record, "pk")?);
            assert_eq!(hex_encode(&secret_key), field(record, "sk")?);
            Ok(())
        }
        "sigGen" => {
            let signature = P::sign(
                &hex_decode(field(record, "sk")?)?,
                &hex_decode(field(record, "message")?)?,
                &context(record)?,
                interface(record)?,
                opt_rand(record)?.as_deref(),
            )?;
            assert_eq!(hex_encode(&signature), field(record, "signature")?);
            Ok(())
        }
        "sigVer" => {
            let expected = field(record, "testPassed")? == "1";
            let actual = P::verify(
                &hex_decode(field(record, "pk")?)?,
                &hex_decode(field(record, "message")?)?,
                &context(record)?,
                interface(record)?,
                &hex_decode(field(record, "signature")?)?,
            );
            // A rejected vector may be malformed (wrong length) or a valid
            // encoding with a bad value; the corpus only asserts rejection.
            assert_eq!(actual.is_ok(), expected);
            Ok(())
        }
        _ => Err(Error::invalid_argument(DETAIL_FIELD)),
    }
}

fn dispatch(record: &Record) -> Result<()> {
    match field(record, "set")? {
        "SLH-DSA-SHA2-128s" => run::<SlhDsaSha2_128s>(record),
        "SLH-DSA-SHA2-128f" => run::<SlhDsaSha2_128f>(record),
        "SLH-DSA-SHA2-192s" => run::<SlhDsaSha2_192s>(record),
        "SLH-DSA-SHA2-192f" => run::<SlhDsaSha2_192f>(record),
        "SLH-DSA-SHA2-256s" => run::<SlhDsaSha2_256s>(record),
        "SLH-DSA-SHA2-256f" => run::<SlhDsaSha2_256f>(record),
        "SLH-DSA-SHAKE-128s" => run::<SlhDsaShake128s>(record),
        "SLH-DSA-SHAKE-128f" => run::<SlhDsaShake128f>(record),
        "SLH-DSA-SHAKE-192s" => run::<SlhDsaShake192s>(record),
        "SLH-DSA-SHAKE-192f" => run::<SlhDsaShake192f>(record),
        "SLH-DSA-SHAKE-256s" => run::<SlhDsaShake256s>(record),
        "SLH-DSA-SHAKE-256f" => run::<SlhDsaShake256f>(record),
        _ => Err(Error::invalid_argument(DETAIL_FIELD)),
    }
}

fn records() -> Result<Vec<Record>> {
    let path = std::env::var("SLHDSA_ACVP_CORPUS").unwrap_or_else(|_| CORPUS.to_owned());
    let text = fs::read_to_string(path).map_err(|_| Error::internal(DETAIL_FIELD))?;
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
    Ok(out)
}

fn run_operation(operation: &str) -> Result<()> {
    let mut executed = 0_usize;
    for record in records()? {
        if field(&record, "op")? == operation {
            if let Err(error) = dispatch(&record) {
                eprintln!(
                    "failed record: set={:?} interface={:?} preHash={:?} hashAlg={:?} deterministic={:?}",
                    optional(&record, "set"),
                    optional(&record, "interface"),
                    optional(&record, "preHash"),
                    optional(&record, "hashAlg"),
                    optional(&record, "deterministic"),
                );
                return Err(error);
            }
            executed = executed.wrapping_add(1);
        }
    }
    assert!(executed > 0);
    Ok(())
}

// REQ: PQC-ALG-003
#[test]
fn acvp_keygen() -> Result<()> {
    run_operation("keyGen")
}

// REQ: PQC-ALG-003
#[test]
fn acvp_siggen() -> Result<()> {
    run_operation("sigGen")
}

// REQ: PQC-ALG-003
#[test]
fn acvp_sigver() -> Result<()> {
    run_operation("sigVer")
}
