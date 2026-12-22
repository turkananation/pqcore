//! Native provider discovery: OpenSSL, BoringSSL, AWS-LC, wolfSSL, liboqs.
//!
//! Presence is not capability. Every peer is probed for the actual
//! ML-KEM/ML-DSA/SLH-DSA API surface, and each algorithm is reported
//! separately: a peer can be installed while one algorithm is missing. The
//! exact probe output (path, version, headers, symbols) is carried into the
//! matrix so an UNAVAILABLE row always states why. No result is synthesized.

use std::cmp::Reverse;
use std::collections::BTreeSet;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::Matrix;

/// Algorithm families reported for every peer.
pub const ALGORITHMS: [&str; 3] = ["ML-KEM", "ML-DSA", "SLH-DSA"];

/// Capability probe for one algorithm family on one peer.
#[derive(Clone, Debug)]
pub struct AlgorithmStatus {
    /// Algorithm family.
    pub algorithm: &'static str,
    /// Whether the peer's own API surface exposes this algorithm.
    pub supported: bool,
    /// Exact probe evidence (header/symbol match or the probe failure).
    pub evidence: String,
}

/// Result of probing one native provider.
#[derive(Clone, Debug)]
pub struct PeerAvailability {
    /// Peer name.
    pub name: &'static str,
    /// Detected version, when the library is present.
    pub version: Option<String>,
    /// Executable or pkg-config identity that was probed.
    pub path: Option<String>,
    /// Whether any installation of the peer was found.
    pub available: bool,
    /// Human-readable summary of the selected installation.
    pub reason: String,
    /// Per-algorithm capability.
    pub algorithms: Vec<AlgorithmStatus>,
}

/// Probes every native provider supported by the harness.
pub fn detect() -> Vec<PeerAvailability> {
    vec![
        detect_openssl(),
        probe_pkg_config_peer("BoringSSL", "boringssl"),
        probe_pkg_config_peer("AWS-LC", "aws-lc"),
        probe_pkg_config_peer("wolfSSL/wolfCrypt", "wolfssl"),
        probe_pkg_config_peer("liboqs", "liboqs"),
    ]
}

fn command_output(program: &Path, args: &[&str]) -> Result<String, String> {
    let output = Command::new(program)
        .args(args)
        .output()
        .map_err(|error| format!("`{} {}` could not run: {error}", program.display(), args.join(" ")))?;
    let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
    let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
    if output.status.success() {
        Ok(if stdout.is_empty() { stderr } else { stdout })
    } else {
        Err(format!(
            "`{} {}` exited with {}; stdout: {}; stderr: {}",
            program.display(),
            args.join(" "),
            output.status,
            if stdout.is_empty() { "(empty)" } else { &stdout },
            if stderr.is_empty() { "(empty)" } else { &stderr },
        ))
    }
}

fn pkg_config(args: &[&str]) -> Result<String, String> {
    command_output(Path::new("pkg-config"), args)
}

/// One line for embedding a multi-line probe in a table cell.
fn one_line(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn version_key(version: &str) -> (u64, u64, u64) {
    let mut parts = version
        .split(|character: char| !character.is_ascii_digit())
        .filter(|part| !part.is_empty())
        .map(|part| part.parse::<u64>().unwrap_or(0));
    (
        parts.next().unwrap_or(0),
        parts.next().unwrap_or(0),
        parts.next().unwrap_or(0),
    )
}

fn empty_algorithms(evidence: &str) -> Vec<AlgorithmStatus> {
    ALGORITHMS
        .iter()
        .map(|algorithm| AlgorithmStatus {
            algorithm,
            supported: false,
            evidence: evidence.to_string(),
        })
        .collect()
}

fn absent_peer(name: &'static str, reason: String) -> PeerAvailability {
    PeerAvailability {
        name,
        version: None,
        path: None,
        available: false,
        reason,
        algorithms: empty_algorithms("no capability probe possible: peer not detected"),
    }
}

// ---------------------------------------------------------------------------
// OpenSSL
// ---------------------------------------------------------------------------

/// OpenSSL executable candidates: explicit override, every `PATH` entry, and
/// the usual install locations. Duplicates are removed by canonical path.
fn openssl_candidates() -> Vec<PathBuf> {
    let mut seen = BTreeSet::new();
    let mut candidates = Vec::new();
    let mut push = |candidate: PathBuf| {
        if candidate.is_file() {
            let key = candidate.canonicalize().unwrap_or_else(|_| candidate.clone());
            if seen.insert(key) {
                candidates.push(candidate);
            }
        }
    };
    if let Some(override_path) = env::var_os("PQCORE_OPENSSL") {
        push(PathBuf::from(override_path));
    }
    if let Some(path) = env::var_os("PATH") {
        for directory in env::split_paths(&path) {
            push(directory.join("openssl"));
        }
    }
    for fixed in [
        "/usr/local/bin/openssl",
        "/usr/local/ssl/bin/openssl",
        "/opt/homebrew/bin/openssl",
        "/usr/bin/openssl",
        "/bin/openssl",
    ] {
        push(PathBuf::from(fixed));
    }
    candidates
}

fn openssl_version(program: &Path) -> Result<String, String> {
    let text = command_output(program, &["version"])?;
    Ok(text
        .split_whitespace()
        .nth(1)
        .unwrap_or("unknown")
        .to_string())
}

fn openssl_algorithm(
    algorithm: &'static str,
    probe: &Result<String, String>,
    needle: &str,
) -> AlgorithmStatus {
    match probe {
        Ok(text) => {
            let matching: Vec<&str> = text
                .lines()
                .filter(|line| line.to_ascii_lowercase().contains(needle))
                .collect();
            if matching.is_empty() {
                AlgorithmStatus {
                    algorithm,
                    supported: false,
                    evidence: format!(
                        "no `{needle}` entry in `openssl list` output: {}",
                        one_line(text)
                    ),
                }
            } else {
                AlgorithmStatus {
                    algorithm,
                    supported: true,
                    evidence: format!(
                        "`openssl list` matched: {}",
                        one_line(&matching.join("; "))
                    ),
                }
            }
        }
        Err(error) => AlgorithmStatus {
            algorithm,
            supported: false,
            evidence: format!("`openssl list` probe failed: {error}"),
        },
    }
}

fn detect_openssl() -> PeerAvailability {
    let candidates = openssl_candidates();
    if candidates.is_empty() {
        return absent_peer(
            "OpenSSL",
            "no `openssl` executable found through PQCORE_OPENSSL, PATH, or the standard \
             /usr/local, /opt/homebrew, /usr and /bin locations"
                .to_string(),
        );
    }

    let mut installations = Vec::new();
    for program in candidates {
        let version = match openssl_version(&program) {
            Ok(version) => version,
            Err(error) => {
                installations.push((
                    program,
                    "unknown".to_string(),
                    empty_algorithms(&format!("version probe failed: {error}")),
                ));
                continue;
            }
        };
        let kem = command_output(&program, &["list", "-kem-algorithms"]);
        let signature = command_output(&program, &["list", "-signature-algorithms"]);
        let algorithms = vec![
            openssl_algorithm("ML-KEM", &kem, "ml-kem"),
            openssl_algorithm("ML-DSA", &signature, "ml-dsa"),
            openssl_algorithm("SLH-DSA", &signature, "slh-dsa"),
        ];
        installations.push((program, version, algorithms));
    }

    // Prefer the newest installation, then the one with the most PQ support.
    installations.sort_by_key(|(_, version, algorithms)| {
        (
            Reverse(version_key(version)),
            Reverse(algorithms.iter().filter(|algorithm| algorithm.supported).count()),
        )
    });
    let (program, version, algorithms) = installations.remove(0);
    let supported: Vec<&str> = algorithms
        .iter()
        .filter(|algorithm| algorithm.supported)
        .map(|algorithm| algorithm.algorithm)
        .collect();
    let others = installations
        .iter()
        .map(|(path, version, algorithms)| {
            let supported: Vec<&str> = algorithms
                .iter()
                .filter(|algorithm| algorithm.supported)
                .map(|algorithm| algorithm.algorithm)
                .collect();
            format!(
                "{} (OpenSSL {version}; {})",
                path.display(),
                if supported.is_empty() {
                    "no PQ algorithms".to_string()
                } else {
                    supported.join(", ")
                }
            )
        })
        .collect::<Vec<_>>()
        .join("; ");
    let reason = format!(
        "selected newest probed installation: OpenSSL {version} at {}; supported: {}{}",
        program.display(),
        if supported.is_empty() {
            "none".to_string()
        } else {
            supported.join(", ")
        },
        if others.is_empty() {
            String::new()
        } else {
            format!("; other probed installations: {others}")
        }
    );
    PeerAvailability {
        name: "OpenSSL",
        version: Some(version),
        path: Some(program.display().to_string()),
        available: true,
        reason,
        algorithms,
    }
}

// ---------------------------------------------------------------------------
// pkg-config peers (BoringSSL, AWS-LC, wolfSSL, liboqs)
// ---------------------------------------------------------------------------

fn symbol_patterns(algorithm: &str) -> (&'static [&'static str], &'static [&'static str]) {
    match algorithm {
        "ML-KEM" => (
            &["MlKem", "MLKEM", "ML_KEM", "ml_kem", "OQS_KEM_ml_kem"],
            &["Kyber", "KYBER", "kyber"],
        ),
        "ML-DSA" => (
            &["MlDsa", "MLDSA", "ML_DSA", "ml_dsa", "OQS_SIG_ml_dsa"],
            &["Dilithium", "DILITHIUM", "dilithium"],
        ),
        _ => (
            &["SlhDsa", "SLHDSA", "SLH_DSA", "slh_dsa", "OQS_SIG_slh_dsa"],
            &["Sphincs", "SPHINCS", "sphincs"],
        ),
    }
}

/// Reports which standardized symbols were found, or which legacy
/// pre-standard symbols exist instead.
fn symbol_evidence(
    symbols: &str,
    standard: &[&str],
    legacy: &[&str],
) -> (bool, String) {
    let standard_hits: Vec<&str> = standard
        .iter()
        .copied()
        .filter(|pattern| symbols.contains(pattern))
        .collect();
    let legacy_hits: Vec<&str> = legacy
        .iter()
        .copied()
        .filter(|pattern| symbols.contains(pattern))
        .collect();
    if !standard_hits.is_empty() {
        (
            true,
            format!("library symbols contain {}", standard_hits.join(", ")),
        )
    } else if !legacy_hits.is_empty() {
        (
            false,
            format!(
                "no standardized symbols; legacy pre-standard symbols present ({})",
                legacy_hits.join(", ")
            ),
        )
    } else {
        (false, "no matching library symbols".to_string())
    }
}

fn header_evidence(
    headers: &str,
    standard: &[&str],
    legacy: &[&str],
) -> (bool, String) {
    let standard_hits: Vec<&str> = standard
        .iter()
        .copied()
        .filter(|pattern| headers.contains(pattern))
        .collect();
    let legacy_hits: Vec<&str> = legacy
        .iter()
        .copied()
        .filter(|pattern| headers.contains(pattern))
        .collect();
    if !standard_hits.is_empty() {
        (true, format!("headers mention {}", standard_hits.join(", ")))
    } else if !legacy_hits.is_empty() {
        (
            false,
            format!(
                "headers only mention pre-standard names ({})",
                legacy_hits.join(", ")
            ),
        )
    } else {
        (false, "headers mention no matching API".to_string())
    }
}

fn find_libraries(libdir: &str, libs: &str) -> Vec<PathBuf> {
    let mut directories = Vec::new();
    if !libdir.is_empty() {
        directories.push(PathBuf::from(libdir));
    }
    for token in libs.split_whitespace() {
        if let Some(directory) = token.strip_prefix("-L") {
            directories.push(PathBuf::from(directory));
        }
    }
    let names: Vec<&str> = libs
        .split_whitespace()
        .filter_map(|token| token.strip_prefix("-l"))
        .collect();
    let mut found = Vec::new();
    for directory in directories {
        for name in &names {
            for file in [format!("lib{name}.so"), format!("lib{name}.a")] {
                let candidate = directory.join(file);
                if candidate.is_file() {
                    found.push(candidate);
                }
            }
        }
    }
    found.sort();
    found.dedup();
    found
}

fn read_symbols(libraries: &[PathBuf]) -> String {
    let mut text = String::new();
    for library in libraries {
        let static_library = library.extension().and_then(|extension| extension.to_str()) == Some("a");
        let mut command = Command::new("nm");
        if static_library {
            command.args(["-g", "--defined-only"]);
        } else {
            command.args(["-D", "--defined-only"]);
        }
        match command.arg(library).output() {
            Ok(output) if output.status.success() => {
                text.push_str(&String::from_utf8_lossy(&output.stdout));
                text.push('\n');
            }
            Ok(output) => {
                text.push_str(&format!(
                    "nm {} failed: {}\n",
                    library.display(),
                    String::from_utf8_lossy(&output.stderr).trim()
                ));
            }
            Err(error) => text.push_str(&format!("nm {} could not run: {error}\n", library.display())),
        }
    }
    text
}

fn collect_headers(directory: &Path, depth: usize, out: &mut String) {
    if depth > 3 {
        return;
    }
    let Ok(entries) = fs::read_dir(directory) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            collect_headers(&path, depth.wrapping_add(1), out);
        } else if path.extension().and_then(|extension| extension.to_str()) == Some("h")
            && let Ok(content) = fs::read_to_string(&path)
        {
            out.push_str(&content);
            out.push('\n');
        }
    }
}

fn read_headers(cflags: &str, includedir: &str) -> String {
    let mut text = String::new();
    for token in cflags.split_whitespace() {
        if let Some(directory) = token.strip_prefix("-I") {
            collect_headers(Path::new(directory), 0, &mut text);
        }
    }
    // pkg-config suppresses -I/usr/include (a system directory), so fall back
    // to the package's declared includedir.
    if text.is_empty() && !includedir.is_empty() {
        collect_headers(Path::new(includedir), 0, &mut text);
    }
    text
}

fn probe_pkg_config_peer(name: &'static str, package: &str) -> PeerAvailability {
    let version = match pkg_config(&["--modversion", package]) {
        Ok(version) => version,
        Err(error) => {
            return absent_peer(
                name,
                format!("pkg-config package `{package}` is not usable: {error}"),
            );
        }
    };
    let libdir = pkg_config(&["--variable=libdir", package]).unwrap_or_default();
    let includedir = pkg_config(&["--variable=includedir", package]).unwrap_or_default();
    let libs = pkg_config(&["--libs-only-l", package]).unwrap_or_default();
    let cflags = pkg_config(&["--cflags-only-I", package]).unwrap_or_default();
    let libraries = find_libraries(&libdir, &libs);
    let symbols = read_symbols(&libraries);
    let headers = read_headers(&cflags, &includedir);

    let algorithms: Vec<AlgorithmStatus> = ALGORITHMS
        .iter()
        .map(|algorithm| {
            let (standard, legacy) = symbol_patterns(algorithm);
            let (symbol_supported, symbol_detail) = symbol_evidence(&symbols, standard, legacy);
            let (header_supported, header_detail) = header_evidence(&headers, standard, legacy);
            // A header alone is not an API: require a library symbol when a
            // library was found, otherwise fall back to the header probe and
            // say so explicitly.
            let supported = if libraries.is_empty() {
                header_supported
            } else {
                symbol_supported
            };
            AlgorithmStatus {
                algorithm,
                supported,
                evidence: format!(
                    "{symbol_detail}; {header_detail}; probed libraries: {}",
                    if libraries.is_empty() {
                        "none".to_string()
                    } else {
                        libraries
                            .iter()
                            .map(|library| library.display().to_string())
                            .collect::<Vec<_>>()
                            .join(", ")
                    }
                ),
            }
        })
        .collect();

    let summary = algorithms
        .iter()
        .map(|algorithm| {
            format!(
                "{} {}",
                algorithm.algorithm,
                if algorithm.supported {
                    "supported"
                } else {
                    "unsupported"
                }
            )
        })
        .collect::<Vec<_>>()
        .join(", ");
    PeerAvailability {
        name,
        version: Some(version.clone()),
        path: Some(format!("pkg-config {package}")),
        available: true,
        reason: format!("pkg-config `{package}` reports {version} ({summary})"),
        algorithms,
    }
}

// ---------------------------------------------------------------------------
// Matrix recording
// ---------------------------------------------------------------------------

/// Records peer availability in the matrix.
///
/// One row is written per peer and algorithm family, so a peer that is
/// installed while an algorithm is missing never collapses into a single
/// "peer unavailable" row. Byte-level adapter rows are recorded separately by
/// [`crate::native_bytes`] when an adapter is built; the capability rows here
/// stay `UNAVAILABLE` with that exact distinction - never a pass.
pub fn record_availability(matrix: &mut Matrix, peers: &[PeerAvailability]) {
    for peer in peers {
        for algorithm in &peer.algorithms {
            let identity = format!(
                "{} {}{}",
                peer.name,
                peer.version.as_deref().unwrap_or("(no version)"),
                peer.path
                    .as_deref()
                    .map(|path| format!(" at {path}"))
                    .unwrap_or_default()
            );
            let detail = if !peer.available {
                format!("{identity}: {}; {}", peer.reason, algorithm.evidence)
            } else if algorithm.supported {
                format!(
                    "{identity}: capability probe succeeded ({}); byte-level interop rows are \
                     recorded separately by the peer adapter when one is built",
                    algorithm.evidence
                )
            } else {
                format!(
                    "{identity}: capability probe found no {} API ({})",
                    algorithm.algorithm, algorithm.evidence
                )
            };
            matrix.unavailable(peer.name, algorithm.algorithm, "all", "all", detail);
        }
    }
}
