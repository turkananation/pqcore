//! RustCrypto peer: independent Rust implementations of ML-KEM, ML-DSA, and
//! SLH-DSA.
//!
//! The checked-in crate versions are pinned in `Cargo.toml`; they are recorded
//! in every matrix row so a result can never be attributed to an unpinned
//! implementation.

use crate::{Matrix, pattern, to_hex};

/// Implementation label for ML-KEM rows.
pub const IMPL_MLKEM: &str = "RustCrypto ml-kem 0.3.8";
/// Implementation label for ML-DSA rows.
pub const IMPL_MLDSA: &str = "RustCrypto ml-dsa 0.1.3";
/// Implementation label for SLH-DSA rows.
pub const IMPL_SLHDSA: &str = "RustCrypto slh-dsa 0.2.0";

fn require_eq(label: &str, ours: &[u8], theirs: &[u8]) -> Result<(), String> {
    if ours == theirs {
        Ok(())
    } else {
        Err(format!(
            "{label} differs: pqcore {} ({} bytes), peer {} ({} bytes)",
            to_hex(ours),
            ours.len(),
            to_hex(theirs),
            theirs.len()
        ))
    }
}

fn require_len(label: &str, bytes: &[u8], expected: usize) -> Result<(), String> {
    if bytes.len() == expected {
        Ok(())
    } else {
        Err(format!(
            "{label}: expected {expected} bytes, got {}",
            bytes.len()
        ))
    }
}

macro_rules! mlkem_case {
    ($matrix:expr, $peer:ty, $ours:ty, $ek:ty, $ct:ty, $name:literal, $pk:literal, $sk:literal, $ct_len:literal) => {{
        use ml_kem::{B32, Decapsulate, KeyExport};

        let matrix = &mut *$matrix;
        let seed: [u8; 64] = crate::pattern_array(concat!("mlkem-keygen-", $name), 64);
        let d: [u8; 32] = seed[..32].try_into().expect("split d");
        let z: [u8; 32] = seed[32..].try_into().expect("split z");

        let (our_pk, our_sk) = <$ours>::keygen_derand(&d, &z).expect("pqcore keygen");
        #[allow(deprecated)]
        let peer_dk = ml_kem::DecapsulationKey::<$peer>::from_seed(ml_kem::Seed::from(seed));
        let peer_ek = peer_dk.encapsulation_key().clone();
        let peer_pk = peer_ek.to_bytes();
        #[allow(deprecated)]
        let peer_sk = ml_kem::ExpandedKeyEncoding::to_expanded_bytes(&peer_dk);

        matrix.check(IMPL_MLKEM, "ML-KEM", $name, "keygen pk bytes", || {
            require_len("pqcore pk", our_pk.as_bytes(), $pk)?;
            require_len("peer pk", peer_pk.as_slice(), $pk)?;
            require_eq("encapsulation key", our_pk.as_bytes(), peer_pk.as_slice())
        });

        matrix.check(IMPL_MLKEM, "ML-KEM", $name, "keygen sk bytes", || {
            require_len("pqcore sk", our_sk.as_secret_slice(), $sk)?;
            require_len("peer sk", peer_sk.as_slice(), $sk)?;
            require_eq("decapsulation key", our_sk.as_secret_slice(), peer_sk.as_slice())
        });

        let message: [u8; 32] = crate::pattern_array(concat!("mlkem-encaps-", $name), 32);
        let (our_ct, our_ss) = <$ours>::encaps_derand(&our_pk, &message).expect("pqcore encaps");
        let (peer_ct, peer_ss) = peer_ek.encapsulate_deterministic(&B32::from(message));

        matrix.check(IMPL_MLKEM, "ML-KEM", $name, "encaps ct bytes", || {
            require_len("pqcore ct", our_ct.as_bytes(), $ct_len)?;
            require_eq("ciphertext", our_ct.as_bytes(), peer_ct.as_slice())
        });
        matrix.check(IMPL_MLKEM, "ML-KEM", $name, "encaps ss bytes", || {
            require_len("pqcore ss", our_ss.as_secret_slice(), 32)?;
            require_eq("shared secret", our_ss.as_secret_slice(), peer_ss.as_slice())
        });

        matrix.check(IMPL_MLKEM, "ML-KEM", $name, "our encaps -> their decaps", || {
            let ct = ml_kem::Ciphertext::<$peer>::try_from(our_ct.as_bytes())
                .map_err(|_| "peer rejected pqcore ciphertext length".to_string())?;
            let their_ss = peer_dk.decapsulate(&ct);
            require_eq("shared secret", our_ss.as_secret_slice(), their_ss.as_slice())
        });

        matrix.check(IMPL_MLKEM, "ML-KEM", $name, "their encaps -> our decaps", || {
            let ct = <$ct>::from_bytes(peer_ct.as_slice())
                .map_err(|error| format!("pqcore rejected peer ciphertext: {error}"))?;
            let our_decaps = <$ours>::decaps(&our_sk, &ct)
                .map_err(|error| format!("pqcore decaps failed: {error}"))?;
            require_eq("shared secret", our_decaps.as_secret_slice(), peer_ss.as_slice())
        });

        matrix.check(IMPL_MLKEM, "ML-KEM", $name, "sk encoding cross-import", || {
            #[allow(deprecated)]
            let imported = <ml_kem::DecapsulationKey<$peer> as ml_kem::ExpandedKeyEncoding>::from_expanded_bytes(
                &ml_kem::ExpandedDecapsulationKey::<$peer>::try_from(our_sk.as_secret_slice())
                    .map_err(|_| "peer rejected pqcore sk length".to_string())?,
            )
            .map_err(|_| "peer rejected pqcore sk encoding".to_string())?;
            let ct = ml_kem::Ciphertext::<$peer>::try_from(our_ct.as_bytes())
                .map_err(|_| "peer rejected pqcore ciphertext length".to_string())?;
            let their_ss = imported.decapsulate(&ct);
            require_eq("shared secret", our_ss.as_secret_slice(), their_ss.as_slice())
        });

        matrix.check(IMPL_MLKEM, "ML-KEM", $name, "implicit rejection agreement", || {
            let mut tampered = peer_ct.clone();
            let index = tampered.len() - 1;
            tampered[index] ^= 0x01;
            let their_ss = peer_dk.decapsulate(&tampered);
            let ct = <$ct>::from_bytes(tampered.as_slice())
                .map_err(|error| format!("pqcore rejected tampered ciphertext: {error}"))?;
            let our_decaps = <$ours>::decaps(&our_sk, &ct)
                .map_err(|error| format!("pqcore decaps failed: {error}"))?;
            require_eq(
                "implicit-rejection secret",
                our_decaps.as_secret_slice(),
                their_ss.as_slice(),
            )?;
            if our_decaps.as_secret_slice() == our_ss.as_secret_slice() {
                return Err("pqcore implicit rejection returned the valid shared secret".into());
            }
            if their_ss.as_slice() == peer_ss.as_slice() {
                return Err("peer implicit rejection returned the valid shared secret".into());
            }
            Ok(())
        });

        matrix.check(IMPL_MLKEM, "ML-KEM", $name, "malformed pk rejection", || {
            let mut malformed = peer_pk.clone();
            malformed[0] = 0xff;
            malformed[1] = 0x0f;
            let peer_rejects = ml_kem::EncapsulationKey::<$peer>::new(
                &ml_kem::Key::<ml_kem::EncapsulationKey<$peer>>::try_from(malformed.as_slice())
                    .map_err(|_| "peer key length".to_string())?,
            )
            .is_err();
            let our_validates = <$ours>::validate_encapsulation_key(malformed.as_slice()).is_err();
            let our_encaps = <$ek>::from_bytes(malformed.as_slice())
                .map_err(|error| format!("pqcore pk length: {error}"))
                .and_then(|ek| {
                    <$ours>::encaps_derand(&ek, &message).map_err(|error| error.to_string())
                });
            if !peer_rejects {
                return Err("peer accepted a non-canonical encapsulation key".into());
            }
            if !our_validates {
                return Err("pqcore validate_encapsulation_key accepted a non-canonical key".into());
            }
            if our_encaps.is_ok() {
                return Err("pqcore encaps accepted a non-canonical encapsulation key".into());
            }
            Ok(())
        });
    }};
}

/// Runs every ML-KEM case against RustCrypto for all three parameter sets.
pub fn run_mlkem(matrix: &mut Matrix) {
    mlkem_case!(
        matrix,
        ml_kem::MlKem512,
        pqcore_mlkem::MlKem512,
        pqcore_mlkem::MlKem512EncapsulationKey,
        pqcore_mlkem::MlKem512Ciphertext,
        "ML-KEM-512",
        800,
        1632,
        768
    );
    mlkem_case!(
        matrix,
        ml_kem::MlKem768,
        pqcore_mlkem::MlKem768,
        pqcore_mlkem::MlKem768EncapsulationKey,
        pqcore_mlkem::MlKem768Ciphertext,
        "ML-KEM-768",
        1184,
        2400,
        1088
    );
    mlkem_case!(
        matrix,
        ml_kem::MlKem1024,
        pqcore_mlkem::MlKem1024,
        pqcore_mlkem::MlKem1024EncapsulationKey,
        pqcore_mlkem::MlKem1024Ciphertext,
        "ML-KEM-1024",
        1568,
        3168,
        1568
    );
}

macro_rules! mldsa_case {
    ($matrix:expr, $peer:ty, $ours:ty, $pk:ty, $sig:ty, $name:literal) => {{
        let matrix = &mut *$matrix;
        let xi: [u8; 32] = crate::pattern_array(concat!("mldsa-keygen-", $name), 32);
        let (our_pk, our_sk) = <$ours>::keygen_derand(&xi).expect("pqcore keygen");
        let peer_sk = ml_dsa::SigningKey::<$peer>::from_seed(&ml_dsa::Seed::from(xi));
        let peer_expanded = peer_sk.expanded_key();
        let peer_pk = peer_expanded.verifying_key();
        let peer_pk_bytes = peer_pk.encode();
        #[allow(deprecated)]
        let peer_sk_bytes = peer_expanded.to_expanded();

        matrix.check(IMPL_MLDSA, "ML-DSA", $name, "keygen pk bytes", || {
            require_len("pqcore pk", our_pk.as_bytes(), peer_pk_bytes.len())?;
            require_eq("verifying key", our_pk.as_bytes(), peer_pk_bytes.as_slice())
        });
        matrix.check(IMPL_MLDSA, "ML-DSA", $name, "keygen sk bytes", || {
            require_len("pqcore sk", our_sk.as_secret_slice(), peer_sk_bytes.len())?;
            require_eq(
                "signing key",
                our_sk.as_secret_slice(),
                peer_sk_bytes.as_slice(),
            )
        });

        let message = pattern(concat!("mldsa-message-", $name), 59);
        let context = pattern(concat!("mldsa-context-", $name), 7);
        let our_signature = {
            let mut signature = <$sig>::from_bytes(&vec![0_u8; <$ours>::SIGNATURE_BYTES])
                .expect("pqcore signature sizing");
            <$ours>::sign(&our_sk, &message, &context, &[0_u8; 32], &mut signature)
                .expect("pqcore sign");
            signature
        };
        let our_signature_bytes = our_signature.as_bytes().to_vec();
        let peer_signature = peer_expanded
            .sign_deterministic(&message, &context)
            .expect("peer sign");

        matrix.check(IMPL_MLDSA, "ML-DSA", $name, "signature bytes", || {
            require_eq(
                "signature",
                &our_signature_bytes,
                peer_signature.encode().as_slice(),
            )
        });

        matrix.check(
            IMPL_MLDSA,
            "ML-DSA",
            $name,
            "our sign -> their verify",
            || {
                let parsed = ml_dsa::Signature::<$peer>::try_from(our_signature_bytes.as_slice())
                    .map_err(|error| format!("peer rejected pqcore signature: {error}"))?;
                if peer_pk.verify_with_context(&message, &context, &parsed) {
                    Ok(())
                } else {
                    Err("peer rejected a pqcore signature".into())
                }
            },
        );

        matrix.check(
            IMPL_MLDSA,
            "ML-DSA",
            $name,
            "their sign -> our verify",
            || {
                let our_pk_typed = <$pk>::from_bytes(peer_pk_bytes.as_slice())
                    .map_err(|error| format!("pqcore rejected peer pk: {error}"))?;
                let our_sig_typed = <$sig>::from_bytes(peer_signature.encode().as_slice())
                    .map_err(|error| format!("pqcore rejected peer signature: {error}"))?;
                <$ours>::verify(&our_pk_typed, &message, &context, &our_sig_typed)
                    .map_err(|error| format!("pqcore rejected a peer signature: {error}"))
            },
        );

        matrix.check(
            IMPL_MLDSA,
            "ML-DSA",
            $name,
            "wrong context rejected",
            || {
                let our_pk_typed = <$pk>::from_bytes(peer_pk_bytes.as_slice())
                    .map_err(|error| format!("pqcore rejected peer pk: {error}"))?;
                let our_sig_typed = <$sig>::from_bytes(peer_signature.encode().as_slice())
                    .map_err(|error| format!("pqcore rejected peer signature: {error}"))?;
                let mut wrong = context.clone();
                wrong.push(0x42);
                let peer_accepts = peer_pk.verify_with_context(&message, &wrong, &peer_signature);
                let our_accepts =
                    <$ours>::verify(&our_pk_typed, &message, &wrong, &our_sig_typed).is_ok();
                if peer_accepts {
                    return Err("peer accepted a signature under the wrong context".into());
                }
                if our_accepts {
                    return Err("pqcore accepted a signature under the wrong context".into());
                }
                Ok(())
            },
        );

        matrix.check(
            IMPL_MLDSA,
            "ML-DSA",
            $name,
            "tampered signature rejected",
            || {
                let mut tampered = peer_signature.encode();
                let index = tampered.len() / 2;
                tampered[index] ^= 0x01;
                let our_pk_typed = <$pk>::from_bytes(peer_pk_bytes.as_slice())
                    .map_err(|error| format!("pqcore rejected peer pk: {error}"))?;
                let peer_accepts = match ml_dsa::Signature::<$peer>::try_from(tampered.as_slice()) {
                    Ok(parsed) => peer_pk.verify_with_context(&message, &context, &parsed),
                    Err(_) => false,
                };
                let our_accepts = match <$sig>::from_bytes(tampered.as_slice()) {
                    Ok(parsed) => {
                        <$ours>::verify(&our_pk_typed, &message, &context, &parsed).is_ok()
                    }
                    Err(_) => false,
                };
                if peer_accepts {
                    return Err("peer accepted a tampered signature".into());
                }
                if our_accepts {
                    return Err("pqcore accepted a tampered signature".into());
                }
                Ok(())
            },
        );
    }};
}

/// Runs every ML-DSA case against RustCrypto for all three parameter sets.
pub fn run_mldsa(matrix: &mut Matrix) {
    mldsa_case!(
        matrix,
        ml_dsa::MlDsa44,
        pqcore_mldsa::MlDsa44,
        pqcore_mldsa::MlDsa44PublicKey,
        pqcore_mldsa::MlDsa44Signature,
        "ML-DSA-44"
    );
    mldsa_case!(
        matrix,
        ml_dsa::MlDsa65,
        pqcore_mldsa::MlDsa65,
        pqcore_mldsa::MlDsa65PublicKey,
        pqcore_mldsa::MlDsa65Signature,
        "ML-DSA-65"
    );
    mldsa_case!(
        matrix,
        ml_dsa::MlDsa87,
        pqcore_mldsa::MlDsa87,
        pqcore_mldsa::MlDsa87PublicKey,
        pqcore_mldsa::MlDsa87Signature,
        "ML-DSA-87"
    );
}

macro_rules! slhdsa_case {
    ($matrix:expr, $peer:ty, $ours:ty, $pk:ty, $sig:ty, $name:literal, $n:literal, $seed:literal) => {{
        use slh_dsa::signature::Keypair;

        let matrix = &mut *$matrix;
        let xi: [u8; $seed] = crate::pattern_array(concat!("slhdsa-keygen-", $name), $seed);
        let (our_pk, our_sk) = <$ours>::keygen_derand(&xi).expect("pqcore keygen");
        let peer_sk = slh_dsa::SigningKey::<$peer>::slh_keygen_internal(
            &xi[..$n],
            &xi[$n..2 * $n],
            &xi[2 * $n..],
        );
        let peer_pk = peer_sk.verifying_key();
        let peer_pk_bytes = peer_pk.to_vec();
        let peer_sk_bytes = peer_sk.to_vec();

        matrix.check(IMPL_SLHDSA, "SLH-DSA", $name, "keygen pk bytes", || {
            require_len("pqcore pk", our_pk.as_bytes(), peer_pk_bytes.len())?;
            require_eq("verifying key", our_pk.as_bytes(), &peer_pk_bytes)
        });
        matrix.check(IMPL_SLHDSA, "SLH-DSA", $name, "keygen sk bytes", || {
            require_len("pqcore sk", our_sk.as_secret_slice(), peer_sk_bytes.len())?;
            require_eq("signing key", our_sk.as_secret_slice(), &peer_sk_bytes)
        });

        let message = pattern(concat!("slhdsa-message-", $name), 33);
        let context = pattern(concat!("slhdsa-context-", $name), 5);
        let mut our_signature = <$sig>::from_bytes(&vec![0_u8; <$ours>::SIGNATURE_BYTES])
            .expect("pqcore signature sizing");
        <$ours>::sign_deterministic(&our_sk, &message, &context, &mut our_signature)
            .expect("pqcore sign");
        let peer_signature = peer_sk
            .try_sign_with_context(&message, &context, None)
            .expect("peer sign");

        matrix.check(IMPL_SLHDSA, "SLH-DSA", $name, "signature bytes", || {
            require_eq(
                "signature",
                our_signature.as_bytes(),
                peer_signature.to_bytes().as_slice(),
            )
        });

        matrix.check(
            IMPL_SLHDSA,
            "SLH-DSA",
            $name,
            "our sign -> their verify",
            || {
                let parsed = slh_dsa::Signature::<$peer>::try_from(our_signature.as_bytes())
                    .map_err(|error| format!("peer rejected pqcore signature: {error}"))?;
                peer_pk
                    .try_verify_with_context(&message, &context, &parsed)
                    .map_err(|error| format!("peer rejected a pqcore signature: {error}"))
            },
        );

        matrix.check(
            IMPL_SLHDSA,
            "SLH-DSA",
            $name,
            "their sign -> our verify",
            || {
                let our_pk_typed = <$pk>::from_bytes(peer_pk_bytes.as_slice())
                    .map_err(|error| format!("pqcore rejected peer pk: {error}"))?;
                let our_sig_typed = <$sig>::from_bytes(peer_signature.to_bytes().as_slice())
                    .map_err(|error| format!("pqcore rejected peer signature: {error}"))?;
                <$ours>::verify(&our_pk_typed, &message, &context, &our_sig_typed)
                    .map_err(|error| format!("pqcore rejected a peer signature: {error}"))
            },
        );

        matrix.check(
            IMPL_SLHDSA,
            "SLH-DSA",
            $name,
            "wrong context rejected",
            || {
                let our_pk_typed = <$pk>::from_bytes(peer_pk_bytes.as_slice())
                    .map_err(|error| format!("pqcore rejected peer pk: {error}"))?;
                let our_sig_typed = <$sig>::from_bytes(peer_signature.to_bytes().as_slice())
                    .map_err(|error| format!("pqcore rejected peer signature: {error}"))?;
                let mut wrong = context.clone();
                wrong.push(0x42);
                let peer_accepts = peer_pk
                    .try_verify_with_context(&message, &wrong, &peer_signature)
                    .is_ok();
                let our_accepts =
                    <$ours>::verify(&our_pk_typed, &message, &wrong, &our_sig_typed).is_ok();
                if peer_accepts {
                    return Err("peer accepted a signature under the wrong context".into());
                }
                if our_accepts {
                    return Err("pqcore accepted a signature under the wrong context".into());
                }
                Ok(())
            },
        );

        matrix.check(
            IMPL_SLHDSA,
            "SLH-DSA",
            $name,
            "tampered signature rejected",
            || {
                let mut tampered = peer_signature.to_bytes();
                let index = tampered.len() / 2;
                tampered[index] ^= 0x01;
                let our_pk_typed = <$pk>::from_bytes(peer_pk_bytes.as_slice())
                    .map_err(|error| format!("pqcore rejected peer pk: {error}"))?;
                let peer_accepts = match slh_dsa::Signature::<$peer>::try_from(tampered.as_slice())
                {
                    Ok(parsed) => peer_pk
                        .try_verify_with_context(&message, &context, &parsed)
                        .is_ok(),
                    Err(_) => false,
                };
                let our_accepts = match <$sig>::from_bytes(tampered.as_slice()) {
                    Ok(parsed) => {
                        <$ours>::verify(&our_pk_typed, &message, &context, &parsed).is_ok()
                    }
                    Err(_) => false,
                };
                if peer_accepts {
                    return Err("peer accepted a tampered signature".into());
                }
                if our_accepts {
                    return Err("pqcore accepted a tampered signature".into());
                }
                Ok(())
            },
        );
    }};
}

/// Runs SLH-DSA cases against RustCrypto.
///
/// The `s` parameter sets are extremely slow to sign; they run only when
/// `include_slow` is set.
pub fn run_slhdsa(matrix: &mut Matrix, include_slow: bool) {
    slhdsa_case!(
        matrix,
        slh_dsa::Sha2_128f,
        pqcore_slhdsa::SlhDsaSha2_128f,
        pqcore_slhdsa::SlhDsaSha2_128fPublicKey,
        pqcore_slhdsa::SlhDsaSha2_128fSignature,
        "SLH-DSA-SHA2-128f",
        16,
        48
    );
    slhdsa_case!(
        matrix,
        slh_dsa::Shake128f,
        pqcore_slhdsa::SlhDsaShake128f,
        pqcore_slhdsa::SlhDsaShake128fPublicKey,
        pqcore_slhdsa::SlhDsaShake128fSignature,
        "SLH-DSA-SHAKE-128f",
        16,
        48
    );
    slhdsa_case!(
        matrix,
        slh_dsa::Sha2_192f,
        pqcore_slhdsa::SlhDsaSha2_192f,
        pqcore_slhdsa::SlhDsaSha2_192fPublicKey,
        pqcore_slhdsa::SlhDsaSha2_192fSignature,
        "SLH-DSA-SHA2-192f",
        24,
        72
    );
    slhdsa_case!(
        matrix,
        slh_dsa::Shake192f,
        pqcore_slhdsa::SlhDsaShake192f,
        pqcore_slhdsa::SlhDsaShake192fPublicKey,
        pqcore_slhdsa::SlhDsaShake192fSignature,
        "SLH-DSA-SHAKE-192f",
        24,
        72
    );
    slhdsa_case!(
        matrix,
        slh_dsa::Sha2_256f,
        pqcore_slhdsa::SlhDsaSha2_256f,
        pqcore_slhdsa::SlhDsaSha2_256fPublicKey,
        pqcore_slhdsa::SlhDsaSha2_256fSignature,
        "SLH-DSA-SHA2-256f",
        32,
        96
    );
    slhdsa_case!(
        matrix,
        slh_dsa::Shake256f,
        pqcore_slhdsa::SlhDsaShake256f,
        pqcore_slhdsa::SlhDsaShake256fPublicKey,
        pqcore_slhdsa::SlhDsaShake256fSignature,
        "SLH-DSA-SHAKE-256f",
        32,
        96
    );

    let slow = [
        ("SLH-DSA-SHA2-128s", 16, 48),
        ("SLH-DSA-SHAKE-128s", 16, 48),
        ("SLH-DSA-SHA2-192s", 24, 72),
        ("SLH-DSA-SHAKE-192s", 24, 72),
        ("SLH-DSA-SHA2-256s", 32, 96),
        ("SLH-DSA-SHAKE-256s", 32, 96),
    ];
    for (name, _n, _seed) in slow {
        if include_slow {
            match name {
                "SLH-DSA-SHA2-128s" => slhdsa_case!(
                    matrix,
                    slh_dsa::Sha2_128s,
                    pqcore_slhdsa::SlhDsaSha2_128s,
                    pqcore_slhdsa::SlhDsaSha2_128sPublicKey,
                    pqcore_slhdsa::SlhDsaSha2_128sSignature,
                    "SLH-DSA-SHA2-128s",
                    16,
                    48
                ),
                "SLH-DSA-SHAKE-128s" => slhdsa_case!(
                    matrix,
                    slh_dsa::Shake128s,
                    pqcore_slhdsa::SlhDsaShake128s,
                    pqcore_slhdsa::SlhDsaShake128sPublicKey,
                    pqcore_slhdsa::SlhDsaShake128sSignature,
                    "SLH-DSA-SHAKE-128s",
                    16,
                    48
                ),
                "SLH-DSA-SHA2-192s" => slhdsa_case!(
                    matrix,
                    slh_dsa::Sha2_192s,
                    pqcore_slhdsa::SlhDsaSha2_192s,
                    pqcore_slhdsa::SlhDsaSha2_192sPublicKey,
                    pqcore_slhdsa::SlhDsaSha2_192sSignature,
                    "SLH-DSA-SHA2-192s",
                    24,
                    72
                ),
                "SLH-DSA-SHAKE-192s" => slhdsa_case!(
                    matrix,
                    slh_dsa::Shake192s,
                    pqcore_slhdsa::SlhDsaShake192s,
                    pqcore_slhdsa::SlhDsaShake192sPublicKey,
                    pqcore_slhdsa::SlhDsaShake192sSignature,
                    "SLH-DSA-SHAKE-192s",
                    24,
                    72
                ),
                "SLH-DSA-SHA2-256s" => slhdsa_case!(
                    matrix,
                    slh_dsa::Sha2_256s,
                    pqcore_slhdsa::SlhDsaSha2_256s,
                    pqcore_slhdsa::SlhDsaSha2_256sPublicKey,
                    pqcore_slhdsa::SlhDsaSha2_256sSignature,
                    "SLH-DSA-SHA2-256s",
                    32,
                    96
                ),
                "SLH-DSA-SHAKE-256s" => slhdsa_case!(
                    matrix,
                    slh_dsa::Shake256s,
                    pqcore_slhdsa::SlhDsaShake256s,
                    pqcore_slhdsa::SlhDsaShake256sPublicKey,
                    pqcore_slhdsa::SlhDsaShake256sSignature,
                    "SLH-DSA-SHAKE-256s",
                    32,
                    96
                ),
                _ => unreachable!(),
            }
        } else {
            matrix.skipped(
                IMPL_SLHDSA,
                "SLH-DSA",
                name,
                "all directions",
                "slow `s` parameter set; rerun with --slow (or PQCORE_INTEROP_SLOW=1)",
            );
        }
    }
}
