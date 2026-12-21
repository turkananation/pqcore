//! Runner for the host-only interoperability harness.
//!
//! Usage:
//!
//! ```text
//! cargo run --release --            # every available peer, fast sets
//! cargo run --release -- --slow     # also SLH-DSA `s` sets (very slow)
//! cargo run --release -- --dart-only
//! cargo run --release -- --rustcrypto-only
//! cargo run --release -- --detect   # availability only
//! ```
//!
//! The Markdown matrix is printed and written to
//! `target/interop-matrix.md`. Exit status is non-zero when any executed case
//! fails.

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
    let run_rustcrypto = !dart_only;
    let run_dart = !rustcrypto_only;

    let matrix = pqcore_interop::with_large_stack(move || {
        let mut matrix = Matrix::new();

        if run_rustcrypto {
            rustcrypto::run_mlkem(&mut matrix);
            rustcrypto::run_mldsa(&mut matrix);
            rustcrypto::run_slhdsa(&mut matrix, slow);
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

        native::record_availability(&mut matrix, &native::detect());
        matrix
    });

    let markdown = matrix.to_markdown();
    println!("{markdown}");
    let out = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("target/interop-matrix.md");
    if let Some(parent) = out.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    if let Err(error) = std::fs::write(&out, &markdown) {
        eprintln!("interop: could not write {}: {error}", out.display());
    }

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
