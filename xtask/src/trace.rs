//! Requirement-tag tracing (`// REQ: PQC-XXXX-NNN`).

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use crate::ToolResult;

const ROOTS: [&str; 3] = ["crates", "kani", "verification"];
const TAG: &str = "// REQ: ";

fn is_source(path: &Path) -> bool {
    matches!(
        path.extension().and_then(|extension| extension.to_str()),
        Some("rs") | Some("c") | Some("h") | Some("toml") | Some("md")
    )
}

fn scan_file(path: &Path, findings: &mut BTreeMap<String, Vec<String>>) -> ToolResult<()> {
    let text = fs::read_to_string(path)?;
    for (line_number, line) in text.lines().enumerate() {
        let mut parts = line.split(TAG);
        let _ = parts.next();
        if let Some(rest) = parts.next() {
            let requirement = match rest.split_whitespace().next() {
                Some(requirement) => requirement,
                None => continue,
            };
            findings
                .entry(requirement.to_owned())
                .or_default()
                .push(format!(
                    "{}:{}",
                    path.display(),
                    line_number.wrapping_add(1)
                ));
        }
    }
    Ok(())
}

pub(crate) fn run() -> ToolResult<()> {
    let mut findings: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for root in ROOTS {
        let mut stack: Vec<PathBuf> = vec![PathBuf::from(root)];
        while let Some(path) = stack.pop() {
            if path.is_dir() {
                for entry in fs::read_dir(&path)? {
                    stack.push(entry?.path());
                }
            } else if is_source(&path) {
                scan_file(&path, &mut findings)?;
            }
        }
    }
    for (requirement, locations) in &findings {
        println!("{requirement}: {}", locations.join(", "));
    }
    println!("trace: {} requirement tags", findings.len());
    Ok(())
}
