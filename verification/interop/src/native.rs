//! Native provider discovery: OpenSSL, BoringSSL, AWS-LC, wolfSSL, liboqs.
//!
//! The harness never assumes a native provider is usable. Each peer is probed
//! on the host, and the exact version or exact absence reason is recorded in
//! the matrix. A native adapter is only meaningful when the installed library
//! exposes the standardized PQ algorithms; OpenSSL before 3.5 does not.

use std::process::Command;

use crate::Matrix;

/// Result of probing one native provider.
#[derive(Clone, Debug)]
pub struct PeerAvailability {
    /// Peer name.
    pub name: &'static str,
    /// Detected version, when the library is present.
    pub version: Option<String>,
    /// Whether PQ interop can run against this peer.
    pub available: bool,
    /// Exact reason for availability or absence.
    pub reason: String,
    /// Algorithm families exposed by the installation.
    pub algorithms: Vec<&'static str>,
}

/// Probes every native provider supported by the harness.
pub fn detect() -> Vec<PeerAvailability> {
    vec![
        detect_openssl(),
        detect_pkg_config_peer("BoringSSL", "boringssl", &["ML-KEM", "ML-DSA", "SLH-DSA"]),
        detect_pkg_config_peer("AWS-LC", "aws-lc", &["ML-KEM", "ML-DSA", "SLH-DSA"]),
        detect_pkg_config_peer("wolfSSL/wolfCrypt", "wolfssl", &[]),
        detect_pkg_config_peer("liboqs", "liboqs", &["ML-KEM", "ML-DSA", "SLH-DSA"]),
    ]
}

fn command_output(program: &str, args: &[&str]) -> Option<String> {
    let output = Command::new(program).args(args).output().ok()?;
    if !output.status.success() {
        return None;
    }
    Some(String::from_utf8_lossy(&output.stdout).into_owned())
}

/// OpenSSL executable discovery.
///
/// `PQCORE_OPENSSL` overrides the binary; otherwise `openssl` is resolved from
/// `PATH`. All other native peers are discovered through `pkg-config` package
/// names (`boringssl`, `aws-lc`, `wolfssl`, `liboqs`) or reported absent.
fn openssl_program() -> String {
    std::env::var("PQCORE_OPENSSL").unwrap_or_else(|_| "openssl".to_string())
}

fn detect_openssl() -> PeerAvailability {
    let program = openssl_program();
    let Some(version_text) = command_output(&program, &["version"]) else {
        return PeerAvailability {
            name: "OpenSSL",
            version: None,
            available: false,
            reason: format!(
                "`{program}` not found or not runnable (set PQCORE_OPENSSL to override)"
            ),
            algorithms: Vec::new(),
        };
    };
    let version = version_text
        .split_whitespace()
        .nth(1)
        .unwrap_or("unknown")
        .to_string();

    let mut algorithms = Vec::new();
    let kem = command_output(&program, &["list", "-kem-algorithms"]).unwrap_or_default();
    if kem.to_ascii_lowercase().contains("ml-kem") {
        algorithms.push("ML-KEM");
    }
    let sig = command_output(&program, &["list", "-signature-algorithms"]).unwrap_or_default();
    if sig.to_ascii_lowercase().contains("ml-dsa") {
        algorithms.push("ML-DSA");
    }
    if sig.to_ascii_lowercase().contains("slh-dsa") {
        algorithms.push("SLH-DSA");
    }

    let reason = if algorithms.is_empty() {
        format!(
            "OpenSSL {version} is installed but exposes no ML-KEM/ML-DSA/SLH-DSA providers; \
             PQ interop requires OpenSSL 3.5 or newer (or a provider build with PQ enabled)"
        )
    } else {
        format!("OpenSSL {version} exposes {}", algorithms.join(", "))
    };

    PeerAvailability {
        name: "OpenSSL",
        version: Some(version),
        available: !algorithms.is_empty(),
        reason,
        algorithms,
    }
}

fn detect_pkg_config_peer(
    name: &'static str,
    package: &str,
    algorithms: &[&'static str],
) -> PeerAvailability {
    let version = command_output("pkg-config", &["--modversion", package])
        .map(|text| text.trim().to_string())
        .filter(|text| !text.is_empty());
    match version {
        Some(version) => PeerAvailability {
            name,
            version: Some(version.clone()),
            available: false,
            reason: format!(
                "{name} {version} is discoverable through pkg-config, but this harness has no \
                 byte-level adapter for it yet"
            ),
            algorithms: Vec::new(),
        },
        None => PeerAvailability {
            name,
            version: None,
            available: false,
            reason: format!(
                "{name} not detected: pkg-config package `{package}` is not installed{}",
                if algorithms.is_empty() {
                    String::new()
                } else {
                    format!(" (expected to expose {})", algorithms.join(", "))
                }
            ),
            algorithms: Vec::new(),
        },
    }
}

/// Records native peer availability in the matrix.
///
/// Native peers without a PQ-capable installation are recorded as
/// `UNAVAILABLE` with the exact probe reason; no result is ever synthesized.
pub fn record_availability(matrix: &mut Matrix, peers: &[PeerAvailability]) {
    for peer in peers {
        if peer.available {
            matrix.unavailable(
                peer.name,
                "all",
                "all",
                "adapter",
                format!(
                    "{} is present ({}), but no byte-level native adapter is implemented in \
                     this harness revision",
                    peer.name, peer.reason
                ),
            );
        } else {
            matrix.unavailable(peer.name, "all", "all", "all", peer.reason.clone());
        }
    }
}
