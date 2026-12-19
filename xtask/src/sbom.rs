//! Deterministic SPDX 2.3 SBOM generation from `cargo metadata`.

use std::collections::BTreeSet;
use std::env;
use std::fs;
use std::path::Path;
use std::process::Command;

use serde_json::Value;

use crate::ToolResult;

const OUTPUT: &str = "sbom/pqcore.spdx";

fn metadata() -> ToolResult<Value> {
    let output = Command::new("cargo")
        .args(["metadata", "--format-version", "1", "--locked", "--offline"])
        .output()?;
    if !output.status.success() {
        return Err("cargo metadata failed".into());
    }
    Ok(serde_json::from_slice(&output.stdout)?)
}

fn string<'a>(value: &'a Value, key: &str) -> ToolResult<&'a str> {
    value
        .get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| format!("metadata field `{key}` is missing").into())
}

fn array<'a>(value: &'a Value, key: &str) -> ToolResult<&'a Vec<Value>> {
    value
        .get(key)
        .and_then(Value::as_array)
        .ok_or_else(|| format!("metadata field `{key}` is missing").into())
}

fn spdx_id(name: &str, version: &str) -> String {
    let mut sanitized = String::from("SPDXRef-Package-");
    for character in name.chars().chain(['-']).chain(version.chars()) {
        if character.is_ascii_alphanumeric() || character == '.' || character == '-' {
            sanitized.push(character);
        } else {
            sanitized.push('-');
        }
    }
    sanitized
}

fn timestamp() -> String {
    match env::var("SOURCE_DATE_EPOCH") {
        Ok(seconds) if seconds.chars().all(|character| character.is_ascii_digit()) => {
            format!("epoch {seconds}")
        }
        _ => String::from("1970-01-01T00:00:00Z"),
    }
}

fn render(metadata: &Value) -> ToolResult<String> {
    let packages = array(metadata, "packages")?;
    let members: BTreeSet<&str> = array(metadata, "workspace_members")?
        .iter()
        .filter_map(Value::as_str)
        .collect();
    let resolve = metadata
        .get("resolve")
        .ok_or("metadata has no resolve graph")?;
    let nodes = array(resolve, "nodes")?;

    let mut entries: Vec<(&str, &str, Option<&str>, String)> = Vec::new();
    for package in packages {
        let name = string(package, "name")?;
        let version = string(package, "version")?;
        let license = package.get("license").and_then(Value::as_str);
        entries.push((name, version, license, spdx_id(name, version)));
    }
    entries.sort_by(|left, right| (left.0, left.1).cmp(&(right.0, right.1)));

    let mut document = String::new();
    document.push_str("SPDXVersion: SPDX-2.3\n");
    document.push_str("DataLicense: CC0-1.0\n");
    document.push_str("SPDXID: SPDXRef-DOCUMENT\n");
    document.push_str("DocumentName: pqcore\n");
    document.push_str("DocumentNamespace: https://spdx.org/spdxdocs/pqcore-0.1.0\n");
    document.push_str("Creator: Tool: pqcore-xtask-0.1.0\n");
    document.push_str(&format!("Created: {}\n", timestamp()));
    document.push('\n');

    for (name, version, license, id) in &entries {
        document.push_str(&format!("PackageName: {name}\n"));
        document.push_str(&format!("SPDXID: {id}\n"));
        document.push_str(&format!("PackageVersion: {version}\n"));
        document.push_str("PackageSupplier: NOASSERTION\n");
        document.push_str("PackageDownloadLocation: NOASSERTION\n");
        document.push_str("FilesAnalyzed: false\n");
        document.push_str("PackageLicenseConcluded: NOASSERTION\n");
        document.push_str(&format!(
            "PackageLicenseDeclared: {}\n",
            license.unwrap_or("NOASSERTION")
        ));
        document.push_str("PackageCopyrightText: NOASSERTION\n");
        document.push('\n');
    }

    for package in packages {
        let id = package
            .get("id")
            .and_then(Value::as_str)
            .ok_or("package id missing")?;
        if members.contains(id) {
            let name = string(package, "name")?;
            let version = string(package, "version")?;
            document.push_str(&format!(
                "Relationship: SPDXRef-DOCUMENT DESCRIBES {}\n",
                spdx_id(name, version)
            ));
        }
    }

    let mut relationships: BTreeSet<(String, String)> = BTreeSet::new();
    for node in nodes {
        let Some(source_id) = node.get("id").and_then(Value::as_str) else {
            continue;
        };
        let Some(source) = packages
            .iter()
            .find(|package| package.get("id").and_then(Value::as_str) == Some(source_id))
        else {
            continue;
        };
        let source_name = string(source, "name")?;
        let source_version = string(source, "version")?;
        for dependency in array(node, "dependencies")? {
            let Some(dependency_id) = dependency.as_str() else {
                continue;
            };
            let Some(target) = packages
                .iter()
                .find(|package| package.get("id").and_then(Value::as_str) == Some(dependency_id))
            else {
                continue;
            };
            let target_name = string(target, "name")?;
            let target_version = string(target, "version")?;
            relationships.insert((
                spdx_id(source_name, source_version),
                spdx_id(target_name, target_version),
            ));
        }
    }
    for (source, target) in relationships {
        document.push_str(&format!("Relationship: {source} DEPENDS_ON {target}\n"));
    }
    Ok(document)
}

pub(crate) fn run(check: bool) -> ToolResult<()> {
    let metadata = metadata()?;
    let document = render(&metadata)?;
    let path = Path::new(OUTPUT);
    if check {
        let existing = fs::read_to_string(path)?;
        if existing == document {
            println!("sbom: ok ({OUTPUT} is current)");
            Ok(())
        } else {
            Err(format!("sbom: {OUTPUT} is stale; run `cargo xtask sbom`").into())
        }
    } else {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(path, document)?;
        println!("sbom: wrote {OUTPUT}");
        Ok(())
    }
}
