//! Runner for the host-only interoperability harness.
//!
//! Usage:
//!
//! ```text
//! cargo run --release --            # every available peer, fast sets
//! cargo run --release -- --slow     # also SLH-DSA `s` sets (very slow)
//! cargo run --release -- --dart-only
//! cargo run --release -- --rustcrypto-only
//! cargo run --release -- --openssl-only  # requires PQCORE_OPENSSL_DIR at build time
//! cargo run --release -- --native-only   # peer discovery rows only
//! cargo run --release -- --no-native     # skip peer discovery rows
//! cargo run --release -- --detect   # availability only
//! ```
//!
//! The Markdown and JSON matrices are printed and written to
//! `target/interop-matrix.md` and `target/interop-matrix.json`. Exit status is
//! non-zero when any executed case fails.

#[cfg(pqcore_openssl_adapter)]
use pqcore_interop::openssl;
use pqcore_interop::{Matrix, Status, dart, native, rustcrypto};

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let has = |flag: &str| args.iter().any(|arg| arg == flag);
    let slow = has("--slow") || std::env::var_os("PQCORE_INTEROP_SLOW").is_some();

    if has("--detect") {
        for peer in native::detect() {
            println!(
                "{}: {} ({})",
                peer.name,
                peer.version.as_deref().unwrap_or("absent"),
                peer.reason
            );
            for algorithm in &peer.algorithms {
                println!(
                    "  {}: {} - {}",
                    algorithm.algorithm,
                    if algorithm.supported {
                        "supported"
                    } else {
                        "unsupported"
                    },
                    algorithm.evidence
                );
            }
        }
        let dart_peer = dart::detect();
        println!(
            "Dart: {} ({})",
            if dart_peer.available {
                "available"
            } else {
                "unavailable"
            },
            dart_peer.reason
        );
        println!("RustCrypto: ml-kem 0.3.8, ml-dsa 0.1.3, slh-dsa 0.2.0 (pinned in Cargo.toml)");
        return;
    }

    let dart_only = has("--dart-only");
    let rustcrypto_only = has("--rustcrypto-only");
    let openssl_only = has("--openssl-only");
    let native_only = has("--native-only");
    let no_native = has("--no-native");
    let run_rustcrypto = !dart_only && !native_only && !openssl_only;
    let run_dart = !rustcrypto_only && !native_only && !openssl_only;
    #[cfg(pqcore_openssl_adapter)]
    let run_openssl = !rustcrypto_only && !dart_only && !native_only;
    #[cfg(not(pqcore_openssl_adapter))]
    if openssl_only {
        eprintln!(
            "interop: --openssl-only requested, but this build has no byte-level OpenSSL \
             adapter (set PQCORE_OPENSSL_DIR to an OpenSSL >= 3.5 prefix and rebuild)"
        );
    }

    let matrix = pqcore_interop::with_large_stack(move || {
        let mut matrix = Matrix::new();

        if run_rustcrypto {
            rustcrypto::run_mlkem(&mut matrix);
            rustcrypto::run_mldsa(&mut matrix);
            rustcrypto::run_slhdsa(&mut matrix, slow);
        }

        #[cfg(pqcore_openssl_adapter)]
        if run_openssl {
            openssl::run(&mut matrix, slow);
        }

        if run_dart {
            match dart::DartPeer::start() {
                Ok(mut peer) => {
                    dart::run_mlkem(&mut matrix, &mut peer);
                    dart::run_mldsa(&mut matrix, &mut peer);
                    dart::run_slhdsa(&mut matrix, &mut peer, slow);
                }
                Err(reason) => dart::record_unavailable(&mut matrix, &reason),
            }
        }

        if !no_native {
            native::record_availability(&mut matrix, &native::detect());
        }
        matrix
    });

    let markdown = matrix.to_markdown();
    println!("{markdown}");
    let out_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("target");
    if let Err(error) = std::fs::create_dir_all(&out_dir) {
        eprintln!("interop: could not create {}: {error}", out_dir.display());
    }
    let out = out_dir.join("interop-matrix.md");
    if let Err(error) = std::fs::write(&out, &markdown) {
        eprintln!("interop: could not write {}: {error}", out.display());
    }
    let json_out = out_dir.join("interop-matrix.json");
    if let Err(error) = std::fs::write(&json_out, matrix.to_json()) {
        eprintln!("interop: could not write {}: {error}", json_out.display());
    }

    eprintln!(
        "interop: {} pass, {} fail, {} unavailable, {} skipped",
        matrix.count("PASS"),
        matrix.count("FAIL"),
        matrix.count("UNAVAILABLE"),
        matrix.count("SKIP"),
    );
    let failed: Vec<_> = matrix
        .rows()
        .iter()
        .filter(|row| matches!(row.status, Status::Fail(_)))
        .collect();
    if !failed.is_empty() {
        eprintln!("interop: {} failing case(s)", failed.len());
        std::process::exit(1);
    }
}
