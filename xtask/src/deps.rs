//! Dependency-edge enforcement from the scaffold policy.

use std::fs;

use toml::Value;

use crate::ToolResult;

const ALLOWED: &[(&str, &[&str])] = &[
    ("pqcore-types", &[]),
    ("pqcore-ct", &["pqcore-types"]),
    ("pqcore-secret", &["pqcore-types", "pqcore-ct"]),
    (
        "pqcore-hash",
        &["pqcore-types", "pqcore-ct", "pqcore-secret"],
    ),
    ("pqcore-math", &["pqcore-types", "pqcore-ct"]),
    (
        "pqcore-drbg",
        &["pqcore-types", "pqcore-ct", "pqcore-secret", "pqcore-hash"],
    ),
    ("pqcore-registry", &["pqcore-types"]),
    ("pqcore-abi", &[]),
    (
        "pqcore-mlkem",
        &[
            "pqcore-types",
            "pqcore-ct",
            "pqcore-secret",
            "pqcore-hash",
            "pqcore-math",
        ],
    ),
    (
        "pqcore-mldsa",
        &[
            "pqcore-types",
            "pqcore-ct",
            "pqcore-secret",
            "pqcore-hash",
            "pqcore-math",
        ],
    ),
    (
        "pqcore-slhdsa",
        &["pqcore-types", "pqcore-ct", "pqcore-secret", "pqcore-hash"],
    ),
    (
        "pqcore-lms",
        &[
            "pqcore-types",
            "pqcore-ct",
            "pqcore-secret",
            "pqcore-hash",
            "pqcore-abi",
        ],
    ),
    (
        "pqcore-xmss",
        &[
            "pqcore-types",
            "pqcore-ct",
            "pqcore-secret",
            "pqcore-hash",
            "pqcore-abi",
        ],
    ),
    (
        "pqcore-fndsa",
        &[
            "pqcore-types",
            "pqcore-ct",
            "pqcore-secret",
            "pqcore-hash",
            "pqcore-math",
        ],
    ),
    (
        "pqcore-hqc",
        &[
            "pqcore-types",
            "pqcore-ct",
            "pqcore-secret",
            "pqcore-hash",
            "pqcore-math",
        ],
    ),
    (
        "pqcore-module",
        &[
            "pqcore-types",
            "pqcore-ct",
            "pqcore-secret",
            "pqcore-hash",
            "pqcore-drbg",
            "pqcore-registry",
            "pqcore-mlkem",
            "pqcore-mldsa",
            "pqcore-slhdsa",
            "pqcore-lms",
            "pqcore-xmss",
        ],
    ),
    (
        "pqcore-platform-std",
        &[
            "pqcore-types",
            "pqcore-secret",
            "pqcore-drbg",
            "pqcore-module",
            "pqcore-entropy",
        ],
    ),
    (
        "pqcore-platform-wasm",
        &[
            "pqcore-types",
            "pqcore-secret",
            "pqcore-drbg",
            "pqcore-module",
        ],
    ),
    (
        "pqcore-platform-baremetal",
        &[
            "pqcore-types",
            "pqcore-secret",
            "pqcore-drbg",
            "pqcore-module",
        ],
    ),
    (
        "pqcore-entropy",
        &["pqcore-types", "pqcore-hash", "pqcore-secret"],
    ),
    (
        "pqcore-hw-backend",
        &[
            "pqcore-types",
            "pqcore-hash",
            "pqcore-math",
            "pqcore-mldsa",
            "pqcore-slhdsa",
            "pqcore-hqc",
            "pqcore-fndsa",
            "pqcore-lms",
            "pqcore-xmss",
        ],
    ),
    ("pqcore-mlkem-simd", &["pqcore-types", "pqcore-math"]),
    (
        "pqcore-hqc-simd",
        &["pqcore-types", "pqcore-secret", "pqcore-hqc"],
    ),
    ("pqcore-mldsa-simd", &["pqcore-types", "pqcore-mldsa"]),
    ("pqcore-fndsa-simd", &["pqcore-types", "pqcore-fndsa"]),
    (
        "pqcore-slhdsa-simd",
        &[
            "pqcore-types",
            "pqcore-slhdsa",
            "pqcore-hash",
            "pqcore-keccak-simd",
        ],
    ),
    (
        "pqcore-lms-simd",
        &[
            "pqcore-types",
            "pqcore-lms",
            "pqcore-hash",
            "pqcore-hash-simd",
            "pqcore-keccak-simd",
        ],
    ),
    (
        "pqcore-xmss-simd",
        &[
            "pqcore-types",
            "pqcore-xmss",
            "pqcore-hash",
            "pqcore-hash-simd",
            "pqcore-keccak-simd",
        ],
    ),
    (
        "pqcore-keccak-simd",
        &["pqcore-types", "pqcore-hash", "pqcore-secret"],
    ),
    (
        "pqcore-hash-simd",
        &["pqcore-types", "pqcore-hash", "pqcore-secret"],
    ),
    (
        "pqcore-ffi",
        &[
            "pqcore-types",
            "pqcore-module",
            "pqcore-abi",
            "pqcore-secret",
            "pqcore-hash",
            "pqcore-lms",
            // Experimental (non-NIST) algorithms: owner-authorized for C ABI exports.
            // pqcore-module remains the FIPS boundary and must not depend on these.
            "pqcore-fndsa",
            "pqcore-hqc",
        ],
    ),
    ("pqcore-ref", &["pqcore-types"]),
    (
        "pqcore-vectors",
        &[
            "pqcore-types",
            "pqcore-hash",
            "pqcore-math",
            "pqcore-mlkem",
            "pqcore-mldsa",
            "pqcore-slhdsa",
            "pqcore-secret",
            "pqcore-ref",
        ],
    ),
];

fn manifest_path(name: &str) -> String {
    match name {
        "pqcore-types" | "pqcore-ct" | "pqcore-hash" | "pqcore-math" | "pqcore-drbg"
        | "pqcore-registry" | "pqcore-abi" => format!("crates/core/{name}/Cargo.toml"),
        "pqcore-secret" => format!("crates/secret/{name}/Cargo.toml"),
        "pqcore-mlkem" | "pqcore-mldsa" | "pqcore-slhdsa" | "pqcore-lms" | "pqcore-xmss" => {
            format!("crates/algos/{name}/Cargo.toml")
        }
        "pqcore-fndsa" | "pqcore-hqc" => format!("crates/algos/experimental/{name}/Cargo.toml"),
        "pqcore-module" => format!("crates/module/{name}/Cargo.toml"),
        "pqcore-ffi" => format!("crates/ffi/{name}/Cargo.toml"),
        "pqcore-ref" | "pqcore-vectors" => format!("crates/tools/{name}/Cargo.toml"),
        "pqcore-mlkem-simd" | "pqcore-mldsa-simd" | "pqcore-slhdsa-simd" | "pqcore-keccak-simd"
        | "pqcore-hqc-simd" | "pqcore-fndsa-simd" | "pqcore-lms-simd" | "pqcore-xmss-simd"
        | "pqcore-hash-simd" => {
            format!("crates/simd/{name}/Cargo.toml")
        }
        _ => format!("crates/platform/{name}/Cargo.toml"),
    }
}

fn workspace_dependencies(name: &str) -> ToolResult<Vec<String>> {
    let path = manifest_path(name);
    let text = fs::read_to_string(&path)?;
    let document: Value = toml::from_str(&text)?;
    let mut dependencies = Vec::new();
    if let Some(table) = document.get("dependencies").and_then(Value::as_table) {
        for key in table.keys() {
            if key.starts_with("pqcore-") {
                dependencies.push(key.clone());
            }
        }
    }
    Ok(dependencies)
}

pub(crate) fn check() -> ToolResult<()> {
    for (name, allowed) in ALLOWED {
        let dependencies = workspace_dependencies(name)?;
        for dependency in &dependencies {
            if !allowed.contains(&dependency.as_str()) {
                return Err(format!(
                    "deps: `{name}` depends on `{dependency}`, which the scaffold policy forbids"
                )
                .into());
            }
        }
    }
    println!(
        "deps: ok ({} crates follow the allowed edges)",
        ALLOWED.len()
    );
    Ok(())
}
