//! Dart peer: the sibling pure-Dart `pqcrypto` package, driven through a
//! generated adapter project over a line protocol.
//!
//! The Dart repository is read-only input: this module copies its committed
//! adapter source into `target/dart-interop`, writes a `pubspec.yaml` that
//! points at the sibling package, and runs it. Nothing is written into the
//! Dart checkout.
//!
//! Protocol: see `dart/pqcore_interop.dart`. Responses are `OK key=value ...`
//! or `ERR message`; every byte string is lowercase hex.

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};

use crate::{Matrix, pattern, to_hex};

/// Implementation label for Dart rows; the exact SDK is appended at runtime.
pub const IMPL_DART: &str = "Dart pqcrypto";

const ADAPTER_SOURCE: &str = include_str!("../dart/pqcore_interop.dart");

/// Host availability of the Dart peer.
#[derive(Clone, Debug)]
pub struct DartAvailability {
    /// Numeric Dart SDK version, when installed.
    pub dart_version: Option<String>,
    /// Version declared by the sibling `pqcrypto` pubspec.
    pub package_version: Option<String>,
    /// Located `pqcrypto` package directory.
    pub package_path: Option<PathBuf>,
    /// Whether the peer can run.
    pub available: bool,
    /// Exact reason for availability or absence.
    pub reason: String,
}

/// Dart executable discovery.
///
/// `PQCORE_DART` overrides the binary; otherwise `dart` is resolved from
/// `PATH`.
fn dart_program() -> String {
    std::env::var("PQCORE_DART").unwrap_or_else(|_| "dart".to_string())
}

/// Locates the Dart SDK and the `pqcrypto` package.
pub fn detect() -> DartAvailability {
    let dart_version = Command::new(dart_program())
        .arg("--version")
        .output()
        .ok()
        .filter(|output| output.status.success())
        .map(|output| {
            let text = String::from_utf8_lossy(&output.stdout).trim().to_string();
            text.split_whitespace()
                .find(|token| {
                    token.starts_with(|c: char| c.is_ascii_digit()) && token.contains('.')
                })
                .unwrap_or(&text)
                .to_string()
        });

    let package_path = locate_package();
    let package_version = package_path.as_deref().and_then(read_package_version);
    match (&dart_version, &package_path) {
        (None, _) => DartAvailability {
            dart_version: None,
            package_version,
            package_path,
            available: false,
            reason: "`dart` not found on PATH".into(),
        },
        (Some(version), None) => DartAvailability {
            dart_version: Some(version.clone()),
            package_version,
            package_path: None,
            available: false,
            reason: match configured_package() {
                Some(path) => format!(
                    "configured Dart package path {} is not a pqcrypto checkout \
                     (expected pubspec.yaml and lib/pqcrypto.dart)",
                    path.display()
                ),
                None => "Dart SDK found but no `pqcrypto` checkout was configured \
                         (set PQCORE_DART_PQCRYPTO_DIR to its directory)"
                    .into(),
            },
        },
        (Some(version), Some(path)) => DartAvailability {
            dart_version: Some(version.clone()),
            package_version: package_version.clone(),
            package_path: Some(path.clone()),
            available: true,
            reason: format!(
                "Dart {version}; pqcrypto {} at {}",
                package_version.as_deref().unwrap_or("(unknown version)"),
                path.display()
            ),
        },
    }
}

/// The explicitly configured Dart package location, if any.
///
/// Discovery is environment-only so the harness is portable across machines:
/// `PQCORE_DART_PQCRYPTO_DIR` names the checkout directly, or
/// `PQCORE_DART_WORKSPACE_ROOT` names a directory containing `pqcrypto/`.
fn configured_package() -> Option<PathBuf> {
    if let Some(dir) = std::env::var_os("PQCORE_DART_PQCRYPTO_DIR") {
        return Some(PathBuf::from(dir));
    }
    std::env::var_os("PQCORE_DART_WORKSPACE_ROOT").map(|root| PathBuf::from(root).join("pqcrypto"))
}

fn read_package_version(path: &Path) -> Option<String> {
    let pubspec = std::fs::read_to_string(path.join("pubspec.yaml")).ok()?;
    pubspec
        .lines()
        .find_map(|line| line.strip_prefix("version:").map(str::trim))
        .map(|version| version.trim_matches('"').to_string())
}

fn locate_package() -> Option<PathBuf> {
    let candidate = configured_package()?;
    if !is_package(&candidate) {
        return None;
    }
    Some(candidate.canonicalize().unwrap_or(candidate))
}

fn is_package(path: &Path) -> bool {
    path.join("pubspec.yaml").is_file() && path.join("lib/pqcrypto.dart").is_file()
}

/// A running Dart adapter process.
pub struct DartPeer {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
    version: String,
}

impl DartPeer {
    /// Prepares the adapter project and starts the Dart process.
    ///
    /// # Errors
    ///
    /// Returns the detection or startup error as a string.
    pub fn start() -> Result<Self, String> {
        let availability = detect();
        if !availability.available {
            return Err(availability.reason);
        }
        let version = format!(
            "Dart {} pqcrypto {}",
            availability.dart_version.as_deref().unwrap_or("?"),
            availability.package_version.as_deref().unwrap_or("?")
        );
        let package = availability
            .package_path
            .ok_or_else(|| "pqcrypto package path missing".to_string())?;
        let project = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("target/dart-interop");
        std::fs::create_dir_all(project.join("bin"))
            .map_err(|error| format!("create {}: {error}", project.display()))?;
        let pubspec = format!(
            "name: pqcore_dart_interop\npublish_to: none\nenvironment:\n  sdk: '>=3.10.0 <4.0.0'\n\
             dependencies:\n  pqcrypto:\n    path: {}\n",
            package.display()
        );
        std::fs::write(project.join("pubspec.yaml"), pubspec)
            .map_err(|error| format!("write pubspec: {error}"))?;
        std::fs::write(project.join("bin/pqcore_interop.dart"), ADAPTER_SOURCE)
            .map_err(|error| format!("write adapter: {error}"))?;

        let pub_get = Command::new(dart_program())
            .args(["pub", "get", "--offline"])
            .current_dir(&project)
            .output()
            .map_err(|error| format!("run dart pub get: {error}"))?;
        if !pub_get.status.success() {
            return Err(format!(
                "dart pub get --offline failed: {}{}",
                String::from_utf8_lossy(&pub_get.stdout),
                String::from_utf8_lossy(&pub_get.stderr)
            ));
        }

        let mut child = Command::new(dart_program())
            .args(["run", "bin/pqcore_interop.dart"])
            .current_dir(&project)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .map_err(|error| format!("spawn dart adapter: {error}"))?;
        let stdin = child.stdin.take().ok_or("dart stdin unavailable")?;
        let stdout = BufReader::new(child.stdout.take().ok_or("dart stdout unavailable")?);
        let mut peer = Self {
            child,
            stdin,
            stdout,
            version,
        };
        let pong = peer.call("ping")?;
        if !pong.contains_key("sdk") {
            return Err("Dart adapter did not answer ping".into());
        }
        Ok(peer)
    }

    /// Human-readable Dart SDK and package version.
    pub fn version(&self) -> &str {
        &self.version
    }

    /// Sends one request line and parses the response.
    ///
    /// # Errors
    ///
    /// Returns the peer's `ERR` text, or an I/O error.
    pub fn call(&mut self, line: &str) -> Result<BTreeMap<String, String>, String> {
        writeln!(self.stdin, "{line}").map_err(|error| format!("write to dart: {error}"))?;
        self.stdin
            .flush()
            .map_err(|error| format!("flush dart: {error}"))?;
        let mut response = String::new();
        let read = self
            .stdout
            .read_line(&mut response)
            .map_err(|error| format!("read from dart: {error}"))?;
        if read == 0 {
            return Err("dart adapter exited unexpectedly".into());
        }
        let response = response.trim_end();
        if let Some(rest) = response.strip_prefix("OK ") {
            let mut map = BTreeMap::new();
            for part in rest.split_whitespace() {
                if let Some((key, value)) = part.split_once('=') {
                    map.insert(key.to_string(), value.to_string());
                }
            }
            Ok(map)
        } else if let Some(rest) = response.strip_prefix("ERR ") {
            Err(rest.to_string())
        } else {
            Err(format!("unexpected dart response: {response}"))
        }
    }

    fn field(map: &BTreeMap<String, String>, key: &str) -> Result<Vec<u8>, String> {
        let text = map
            .get(key)
            .ok_or_else(|| format!("dart response missing `{key}`"))?;
        crate::from_hex(text)
    }

    /// Dart ML-KEM key generation from a 64-byte `d || z` seed.
    pub fn mlkem_keygen(&mut self, alg: &str, seed: &[u8]) -> Result<(Vec<u8>, Vec<u8>), String> {
        let map = self.call(&format!("mlkem_keygen alg={alg} seed={}", to_hex(seed)))?;
        Ok((Self::field(&map, "pk")?, Self::field(&map, "sk")?))
    }

    /// Dart ML-KEM deterministic encapsulation.
    pub fn mlkem_encaps(
        &mut self,
        alg: &str,
        pk: &[u8],
        message: &[u8],
    ) -> Result<(Vec<u8>, Vec<u8>), String> {
        let map = self.call(&format!(
            "mlkem_encaps alg={alg} pk={} m={}",
            to_hex(pk),
            to_hex(message)
        ))?;
        Ok((Self::field(&map, "ct")?, Self::field(&map, "ss")?))
    }

    /// Dart ML-KEM decapsulation.
    pub fn mlkem_decaps(&mut self, alg: &str, sk: &[u8], ct: &[u8]) -> Result<Vec<u8>, String> {
        let map = self.call(&format!(
            "mlkem_decaps alg={alg} sk={} ct={}",
            to_hex(sk),
            to_hex(ct)
        ))?;
        Self::field(&map, "ss")
    }

    /// Dart ML-DSA key generation from a 32-byte seed.
    pub fn mldsa_keygen(&mut self, alg: &str, seed: &[u8]) -> Result<(Vec<u8>, Vec<u8>), String> {
        let map = self.call(&format!("mldsa_keygen alg={alg} seed={}", to_hex(seed)))?;
        Ok((Self::field(&map, "pk")?, Self::field(&map, "sk")?))
    }

    /// Dart deterministic ML-DSA signing.
    pub fn mldsa_sign(
        &mut self,
        alg: &str,
        sk: &[u8],
        message: &[u8],
        context: &[u8],
    ) -> Result<Vec<u8>, String> {
        let map = self.call(&format!(
            "mldsa_sign alg={alg} sk={} msg={} ctx={} rnd={}",
            to_hex(sk),
            to_hex(message),
            to_hex(context),
            to_hex(&[0_u8; 32])
        ))?;
        Self::field(&map, "sig")
    }

    /// Dart ML-DSA verification.
    pub fn mldsa_verify(
        &mut self,
        alg: &str,
        pk: &[u8],
        message: &[u8],
        context: &[u8],
        signature: &[u8],
    ) -> Result<bool, String> {
        let map = self.call(&format!(
            "mldsa_verify alg={alg} pk={} msg={} ctx={} sig={}",
            to_hex(pk),
            to_hex(message),
            to_hex(context),
            to_hex(signature)
        ))?;
        Ok(map.get("valid").map(String::as_str) == Some("1"))
    }

    /// Dart SLH-DSA key generation from a `3n`-byte seed.
    pub fn slhdsa_keygen(&mut self, alg: &str, seed: &[u8]) -> Result<(Vec<u8>, Vec<u8>), String> {
        let map = self.call(&format!("slhdsa_keygen alg={alg} seed={}", to_hex(seed)))?;
        Ok((Self::field(&map, "pk")?, Self::field(&map, "sk")?))
    }

    /// Dart deterministic SLH-DSA signing.
    pub fn slhdsa_sign(
        &mut self,
        alg: &str,
        sk: &[u8],
        message: &[u8],
        context: &[u8],
    ) -> Result<Vec<u8>, String> {
        let map = self.call(&format!(
            "slhdsa_sign alg={alg} sk={} msg={} ctx={} mode=det",
            to_hex(sk),
            to_hex(message),
            to_hex(context)
        ))?;
        Self::field(&map, "sig")
    }

    /// Dart SLH-DSA verification.
    pub fn slhdsa_verify(
        &mut self,
        alg: &str,
        pk: &[u8],
        message: &[u8],
        context: &[u8],
        signature: &[u8],
    ) -> Result<bool, String> {
        let map = self.call(&format!(
            "slhdsa_verify alg={alg} pk={} msg={} ctx={} sig={}",
            to_hex(pk),
            to_hex(message),
            to_hex(context),
            to_hex(signature)
        ))?;
        Ok(map.get("valid").map(String::as_str) == Some("1"))
    }
}

impl Drop for DartPeer {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn require_eq(label: &str, ours: &[u8], theirs: &[u8]) -> Result<(), String> {
    if ours == theirs {
        Ok(())
    } else {
        Err(format!(
            "{label} differs: pqcore {} ({} bytes), Dart {} ({} bytes)",
            to_hex(ours),
            ours.len(),
            to_hex(theirs),
            theirs.len()
        ))
    }
}

macro_rules! dart_mlkem_case {
    ($matrix:expr, $peer:expr, $ours:ty, $ek:ty, $ct:ty, $name:literal, $pk:literal, $sk:literal, $ct_len:literal) => {{
        let matrix = &mut *$matrix;
        let peer = &mut *$peer;
        let label: &'static str =
            Box::leak(format!("Dart pqcrypto ({})", peer.version()).into_boxed_str());

        let seed = pattern(concat!("mlkem-keygen-", $name), 64);
        let d: [u8; 32] = seed[..32].try_into().expect("split d");
        let z: [u8; 32] = seed[32..].try_into().expect("split z");
        let (our_pk, our_sk) = <$ours>::keygen_derand(&d, &z).expect("pqcore keygen");
        let (dart_pk, dart_sk) = peer.mlkem_keygen($name, &seed).expect("dart keygen");

        matrix.check(label, "ML-KEM", $name, "keygen pk bytes", || {
            require_eq("encapsulation key", our_pk.as_bytes(), &dart_pk)?;
            if dart_pk.len() != $pk {
                return Err(format!("Dart pk length {} != {}", dart_pk.len(), $pk));
            }
            Ok(())
        });
        matrix.check(label, "ML-KEM", $name, "keygen sk bytes", || {
            require_eq("decapsulation key", our_sk.as_secret_slice(), &dart_sk)?;
            if dart_sk.len() != $sk {
                return Err(format!("Dart sk length {} != {}", dart_sk.len(), $sk));
            }
            Ok(())
        });

        let message: [u8; 32] = crate::pattern_array(concat!("mlkem-encaps-", $name), 32);
        let (our_ct, our_ss) = <$ours>::encaps_derand(&our_pk, &message).expect("pqcore encaps");
        let (dart_ct, dart_ss) = peer
            .mlkem_encaps($name, &dart_pk, &message)
            .expect("dart encaps");

        matrix.check(label, "ML-KEM", $name, "encaps ct bytes", || {
            if dart_ct.len() != $ct_len {
                return Err(format!("Dart ct length {} != {}", dart_ct.len(), $ct_len));
            }
            require_eq("ciphertext", our_ct.as_bytes(), &dart_ct)
        });
        matrix.check(label, "ML-KEM", $name, "encaps ss bytes", || {
            require_eq("shared secret", our_ss.as_secret_slice(), &dart_ss)
        });

        matrix.check(label, "ML-KEM", $name, "our encaps -> their decaps", || {
            let their_ss = peer
                .mlkem_decaps($name, &dart_sk, our_ct.as_bytes())
                .map_err(|error| format!("Dart decaps rejected pqcore ciphertext: {error}"))?;
            require_eq("shared secret", our_ss.as_secret_slice(), &their_ss)
        });

        matrix.check(label, "ML-KEM", $name, "their encaps -> our decaps", || {
            let ct = <$ct>::from_bytes(&dart_ct)
                .map_err(|error| format!("pqcore rejected Dart ciphertext: {error}"))?;
            let our_decaps = <$ours>::decaps(&our_sk, &ct)
                .map_err(|error| format!("pqcore decaps failed: {error}"))?;
            require_eq("shared secret", our_decaps.as_secret_slice(), &dart_ss)
        });

        matrix.check(
            label,
            "ML-KEM",
            $name,
            "implicit rejection agreement",
            || {
                let mut tampered = dart_ct.clone();
                let index = tampered.len() - 1;
                tampered[index] ^= 0x01;
                let their_ss = peer
                    .mlkem_decaps($name, our_sk.as_secret_slice(), &tampered)
                    .map_err(|error| format!("Dart decaps failed: {error}"))?;
                let ct = <$ct>::from_bytes(&tampered)
                    .map_err(|error| format!("pqcore rejected tampered ciphertext: {error}"))?;
                let our_decaps = <$ours>::decaps(&our_sk, &ct)
                    .map_err(|error| format!("pqcore decaps failed: {error}"))?;
                require_eq(
                    "implicit-rejection secret",
                    our_decaps.as_secret_slice(),
                    &their_ss,
                )?;
                if our_decaps.as_secret_slice() == our_ss.as_secret_slice() {
                    return Err("pqcore implicit rejection returned the valid shared secret".into());
                }
                Ok(())
            },
        );

        matrix.check(label, "ML-KEM", $name, "malformed pk rejection", || {
            let mut malformed = dart_pk.clone();
            malformed[0] = 0xff;
            malformed[1] = 0x0f;
            let dart_rejects = peer.mlkem_encaps($name, &malformed, &message).is_err();
            let our_validates = <$ours>::validate_encapsulation_key(&malformed).is_err();
            let our_encaps = <$ek>::from_bytes(&malformed)
                .map_err(|error| format!("pqcore pk length: {error}"))
                .and_then(|ek| {
                    <$ours>::encaps_derand(&ek, &message).map_err(|error| error.to_string())
                });
            if !dart_rejects {
                return Err("Dart accepted a non-canonical encapsulation key".into());
            }
            if !our_validates {
                return Err(
                    "pqcore validate_encapsulation_key accepted a non-canonical key".into(),
                );
            }
            if our_encaps.is_ok() {
                return Err("pqcore encaps accepted a non-canonical encapsulation key".into());
            }
            Ok(())
        });
    }};
}

macro_rules! dart_mldsa_case {
    ($matrix:expr, $peer:expr, $ours:ty, $pk:ty, $sig:ty, $name:literal) => {{
        let matrix = &mut *$matrix;
        let peer = &mut *$peer;
        let label: &'static str =
            Box::leak(format!("Dart pqcrypto ({})", peer.version()).into_boxed_str());

        let xi: [u8; 32] = crate::pattern_array(concat!("mldsa-keygen-", $name), 32);
        let (our_pk, our_sk) = <$ours>::keygen_derand(&xi).expect("pqcore keygen");
        let (dart_pk, dart_sk) = peer.mldsa_keygen($name, &xi).expect("dart keygen");

        matrix.check(label, "ML-DSA", $name, "keygen pk bytes", || {
            require_eq("verifying key", our_pk.as_bytes(), &dart_pk)
        });
        matrix.check(label, "ML-DSA", $name, "keygen sk bytes", || {
            require_eq("signing key", our_sk.as_secret_slice(), &dart_sk)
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
        let dart_signature = peer
            .mldsa_sign($name, &dart_sk, &message, &context)
            .expect("dart sign");

        matrix.check(label, "ML-DSA", $name, "signature bytes", || {
            require_eq("signature", our_signature.as_bytes(), &dart_signature)
        });
        matrix.check(label, "ML-DSA", $name, "our sign -> their verify", || {
            if peer
                .mldsa_verify(
                    $name,
                    &dart_pk,
                    &message,
                    &context,
                    our_signature.as_bytes(),
                )
                .map_err(|error| format!("Dart verify failed: {error}"))?
            {
                Ok(())
            } else {
                Err("Dart rejected a pqcore signature".into())
            }
        });
        matrix.check(label, "ML-DSA", $name, "their sign -> our verify", || {
            let our_pk_typed = <$pk>::from_bytes(&dart_pk)
                .map_err(|error| format!("pqcore rejected Dart pk: {error}"))?;
            let our_sig_typed = <$sig>::from_bytes(&dart_signature)
                .map_err(|error| format!("pqcore rejected Dart signature: {error}"))?;
            <$ours>::verify(&our_pk_typed, &message, &context, &our_sig_typed)
                .map_err(|error| format!("pqcore rejected a Dart signature: {error}"))
        });
        matrix.check(label, "ML-DSA", $name, "wrong context rejected", || {
            let our_pk_typed = <$pk>::from_bytes(&dart_pk)
                .map_err(|error| format!("pqcore rejected Dart pk: {error}"))?;
            let our_sig_typed = <$sig>::from_bytes(&dart_signature)
                .map_err(|error| format!("pqcore rejected Dart signature: {error}"))?;
            let mut wrong = context.clone();
            wrong.push(0x42);
            let dart_accepts = peer
                .mldsa_verify($name, &dart_pk, &message, &wrong, &dart_signature)
                .map_err(|error| format!("Dart verify failed: {error}"))?;
            let our_accepts =
                <$ours>::verify(&our_pk_typed, &message, &wrong, &our_sig_typed).is_ok();
            if dart_accepts {
                return Err("Dart accepted a signature under the wrong context".into());
            }
            if our_accepts {
                return Err("pqcore accepted a signature under the wrong context".into());
            }
            Ok(())
        });
        matrix.check(
            label,
            "ML-DSA",
            $name,
            "tampered signature rejected",
            || {
                let mut tampered = dart_signature.clone();
                let index = tampered.len() / 2;
                tampered[index] ^= 0x01;
                let our_pk_typed = <$pk>::from_bytes(&dart_pk)
                    .map_err(|error| format!("pqcore rejected Dart pk: {error}"))?;
                let dart_accepts = peer
                    .mldsa_verify($name, &dart_pk, &message, &context, &tampered)
                    .map_err(|error| format!("Dart verify failed: {error}"))?;
                let our_accepts = match <$sig>::from_bytes(&tampered) {
                    Ok(parsed) => {
                        <$ours>::verify(&our_pk_typed, &message, &context, &parsed).is_ok()
                    }
                    Err(_) => false,
                };
                if dart_accepts {
                    return Err("Dart accepted a tampered signature".into());
                }
                if our_accepts {
                    return Err("pqcore accepted a tampered signature".into());
                }
                Ok(())
            },
        );
    }};
}

macro_rules! dart_slhdsa_case {
    ($matrix:expr, $peer:expr, $ours:ty, $pk:ty, $sig:ty, $name:literal, $seed:literal) => {{
        let matrix = &mut *$matrix;
        let peer = &mut *$peer;
        let label: &'static str =
            Box::leak(format!("Dart pqcrypto ({})", peer.version()).into_boxed_str());

        let xi: [u8; $seed] = crate::pattern_array(concat!("slhdsa-keygen-", $name), $seed);
        let (our_pk, our_sk) = <$ours>::keygen_derand(&xi).expect("pqcore keygen");
        let (dart_pk, dart_sk) = peer.slhdsa_keygen($name, &xi).expect("dart keygen");

        matrix.check(label, "SLH-DSA", $name, "keygen pk bytes", || {
            require_eq("verifying key", our_pk.as_bytes(), &dart_pk)
        });
        matrix.check(label, "SLH-DSA", $name, "keygen sk bytes", || {
            require_eq("signing key", our_sk.as_secret_slice(), &dart_sk)
        });

        let message = pattern(concat!("slhdsa-message-", $name), 33);
        let context = pattern(concat!("slhdsa-context-", $name), 5);
        let mut our_signature = <$sig>::from_bytes(&vec![0_u8; <$ours>::SIGNATURE_BYTES])
            .expect("pqcore signature sizing");
        <$ours>::sign_deterministic(&our_sk, &message, &context, &mut our_signature)
            .expect("pqcore sign");
        let dart_signature = peer
            .slhdsa_sign($name, &dart_sk, &message, &context)
            .expect("dart sign");

        matrix.check(label, "SLH-DSA", $name, "signature bytes", || {
            require_eq("signature", our_signature.as_bytes(), &dart_signature)
        });
        matrix.check(label, "SLH-DSA", $name, "our sign -> their verify", || {
            if peer
                .slhdsa_verify(
                    $name,
                    &dart_pk,
                    &message,
                    &context,
                    our_signature.as_bytes(),
                )
                .map_err(|error| format!("Dart verify failed: {error}"))?
            {
                Ok(())
            } else {
                Err("Dart rejected a pqcore signature".into())
            }
        });
        matrix.check(label, "SLH-DSA", $name, "their sign -> our verify", || {
            let our_pk_typed = <$pk>::from_bytes(&dart_pk)
                .map_err(|error| format!("pqcore rejected Dart pk: {error}"))?;
            let our_sig_typed = <$sig>::from_bytes(&dart_signature)
                .map_err(|error| format!("pqcore rejected Dart signature: {error}"))?;
            <$ours>::verify(&our_pk_typed, &message, &context, &our_sig_typed)
                .map_err(|error| format!("pqcore rejected a Dart signature: {error}"))
        });
        matrix.check(
            label,
            "SLH-DSA",
            $name,
            "tampered signature rejected",
            || {
                let mut tampered = dart_signature.clone();
                let index = tampered.len() / 2;
                tampered[index] ^= 0x01;
                let our_pk_typed = <$pk>::from_bytes(&dart_pk)
                    .map_err(|error| format!("pqcore rejected Dart pk: {error}"))?;
                let dart_accepts = peer
                    .slhdsa_verify($name, &dart_pk, &message, &context, &tampered)
                    .map_err(|error| format!("Dart verify failed: {error}"))?;
                let our_accepts = match <$sig>::from_bytes(&tampered) {
                    Ok(parsed) => {
                        <$ours>::verify(&our_pk_typed, &message, &context, &parsed).is_ok()
                    }
                    Err(_) => false,
                };
                if dart_accepts {
                    return Err("Dart accepted a tampered signature".into());
                }
                if our_accepts {
                    return Err("pqcore accepted a tampered signature".into());
                }
                Ok(())
            },
        );
    }};
}

/// Records Dart unavailability for every family.
pub fn record_unavailable(matrix: &mut Matrix, reason: &str) {
    for algorithm in ["ML-KEM", "ML-DSA", "SLH-DSA"] {
        matrix.unavailable(IMPL_DART, algorithm, "all", "all", reason.to_string());
    }
}

/// Runs ML-KEM bidirectional cases against Dart.
pub fn run_mlkem(matrix: &mut Matrix, peer: &mut DartPeer) {
    dart_mlkem_case!(
        matrix,
        peer,
        pqcore_mlkem::MlKem512,
        pqcore_mlkem::MlKem512EncapsulationKey,
        pqcore_mlkem::MlKem512Ciphertext,
        "ML-KEM-512",
        800,
        1632,
        768
    );
    dart_mlkem_case!(
        matrix,
        peer,
        pqcore_mlkem::MlKem768,
        pqcore_mlkem::MlKem768EncapsulationKey,
        pqcore_mlkem::MlKem768Ciphertext,
        "ML-KEM-768",
        1184,
        2400,
        1088
    );
    dart_mlkem_case!(
        matrix,
        peer,
        pqcore_mlkem::MlKem1024,
        pqcore_mlkem::MlKem1024EncapsulationKey,
        pqcore_mlkem::MlKem1024Ciphertext,
        "ML-KEM-1024",
        1568,
        3168,
        1568
    );
}

/// Runs ML-DSA bidirectional cases against Dart.
pub fn run_mldsa(matrix: &mut Matrix, peer: &mut DartPeer) {
    dart_mldsa_case!(
        matrix,
        peer,
        pqcore_mldsa::MlDsa44,
        pqcore_mldsa::MlDsa44PublicKey,
        pqcore_mldsa::MlDsa44Signature,
        "ML-DSA-44"
    );
    dart_mldsa_case!(
        matrix,
        peer,
        pqcore_mldsa::MlDsa65,
        pqcore_mldsa::MlDsa65PublicKey,
        pqcore_mldsa::MlDsa65Signature,
        "ML-DSA-65"
    );
    dart_mldsa_case!(
        matrix,
        peer,
        pqcore_mldsa::MlDsa87,
        pqcore_mldsa::MlDsa87PublicKey,
        pqcore_mldsa::MlDsa87Signature,
        "ML-DSA-87"
    );
}

/// Runs SLH-DSA cases against Dart; slow `s` sets only when `include_slow`.
pub fn run_slhdsa(matrix: &mut Matrix, peer: &mut DartPeer, include_slow: bool) {
    dart_slhdsa_case!(
        matrix,
        peer,
        pqcore_slhdsa::SlhDsaSha2_128f,
        pqcore_slhdsa::SlhDsaSha2_128fPublicKey,
        pqcore_slhdsa::SlhDsaSha2_128fSignature,
        "SLH-DSA-SHA2-128f",
        48
    );
    dart_slhdsa_case!(
        matrix,
        peer,
        pqcore_slhdsa::SlhDsaShake128f,
        pqcore_slhdsa::SlhDsaShake128fPublicKey,
        pqcore_slhdsa::SlhDsaShake128fSignature,
        "SLH-DSA-SHAKE-128f",
        48
    );
    dart_slhdsa_case!(
        matrix,
        peer,
        pqcore_slhdsa::SlhDsaSha2_192f,
        pqcore_slhdsa::SlhDsaSha2_192fPublicKey,
        pqcore_slhdsa::SlhDsaSha2_192fSignature,
        "SLH-DSA-SHA2-192f",
        72
    );
    dart_slhdsa_case!(
        matrix,
        peer,
        pqcore_slhdsa::SlhDsaShake192f,
        pqcore_slhdsa::SlhDsaShake192fPublicKey,
        pqcore_slhdsa::SlhDsaShake192fSignature,
        "SLH-DSA-SHAKE-192f",
        72
    );
    dart_slhdsa_case!(
        matrix,
        peer,
        pqcore_slhdsa::SlhDsaSha2_256f,
        pqcore_slhdsa::SlhDsaSha2_256fPublicKey,
        pqcore_slhdsa::SlhDsaSha2_256fSignature,
        "SLH-DSA-SHA2-256f",
        96
    );
    dart_slhdsa_case!(
        matrix,
        peer,
        pqcore_slhdsa::SlhDsaShake256f,
        pqcore_slhdsa::SlhDsaShake256fPublicKey,
        pqcore_slhdsa::SlhDsaShake256fSignature,
        "SLH-DSA-SHAKE-256f",
        96
    );

    let slow = [
        "SLH-DSA-SHA2-128s",
        "SLH-DSA-SHAKE-128s",
        "SLH-DSA-SHA2-192s",
        "SLH-DSA-SHAKE-192s",
        "SLH-DSA-SHA2-256s",
        "SLH-DSA-SHAKE-256s",
    ];
    for name in slow {
        if include_slow {
            match name {
                "SLH-DSA-SHA2-128s" => dart_slhdsa_case!(
                    matrix,
                    peer,
                    pqcore_slhdsa::SlhDsaSha2_128s,
                    pqcore_slhdsa::SlhDsaSha2_128sPublicKey,
                    pqcore_slhdsa::SlhDsaSha2_128sSignature,
                    "SLH-DSA-SHA2-128s",
                    48
                ),
                "SLH-DSA-SHAKE-128s" => dart_slhdsa_case!(
                    matrix,
                    peer,
                    pqcore_slhdsa::SlhDsaShake128s,
                    pqcore_slhdsa::SlhDsaShake128sPublicKey,
                    pqcore_slhdsa::SlhDsaShake128sSignature,
                    "SLH-DSA-SHAKE-128s",
                    48
                ),
                "SLH-DSA-SHA2-192s" => dart_slhdsa_case!(
                    matrix,
                    peer,
                    pqcore_slhdsa::SlhDsaSha2_192s,
                    pqcore_slhdsa::SlhDsaSha2_192sPublicKey,
                    pqcore_slhdsa::SlhDsaSha2_192sSignature,
                    "SLH-DSA-SHA2-192s",
                    72
                ),
                "SLH-DSA-SHAKE-192s" => dart_slhdsa_case!(
                    matrix,
                    peer,
                    pqcore_slhdsa::SlhDsaShake192s,
                    pqcore_slhdsa::SlhDsaShake192sPublicKey,
                    pqcore_slhdsa::SlhDsaShake192sSignature,
                    "SLH-DSA-SHAKE-192s",
                    72
                ),
                "SLH-DSA-SHA2-256s" => dart_slhdsa_case!(
                    matrix,
                    peer,
                    pqcore_slhdsa::SlhDsaSha2_256s,
                    pqcore_slhdsa::SlhDsaSha2_256sPublicKey,
                    pqcore_slhdsa::SlhDsaSha2_256sSignature,
                    "SLH-DSA-SHA2-256s",
                    96
                ),
                "SLH-DSA-SHAKE-256s" => dart_slhdsa_case!(
                    matrix,
                    peer,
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
                IMPL_DART,
                "SLH-DSA",
                name,
                "all directions",
                "slow `s` parameter set; rerun with --slow (or PQCORE_INTEROP_SLOW=1)",
            );
        }
    }
}
