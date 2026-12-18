//! Hardware-track lint for kernel sources.

use std::fs;
use std::path::PathBuf;

use crate::ToolResult;

const ROOTS: [&str; 2] = ["hw/rtl", "hw/cosim"];
const FORBIDDEN: [&str; 6] = ["f32", "f64", "std::", "panic!", "unwrap(", "todo!"];
const SPEC: &str = "docs/hw/KERNEL_SPEC.md";

pub(crate) fn lint() -> ToolResult<()> {
    if !PathBuf::from(SPEC).exists() {
        return Err(format!("hw-lint: missing {SPEC}").into());
    }
    let mut findings = 0_usize;
    for root in ROOTS {
        let mut stack: Vec<PathBuf> = vec![PathBuf::from(root)];
        while let Some(path) = stack.pop() {
            if path.is_dir() {
                for entry in fs::read_dir(&path)? {
                    stack.push(entry?.path());
                }
            } else {
                let text = fs::read_to_string(&path)?;
                for (line_number, line) in text.lines().enumerate() {
                    for token in FORBIDDEN {
                        if line.contains(token) {
                            findings = findings.wrapping_add(1);
                            println!(
                                "hw-lint: {}:{}: forbidden `{token}`",
                                path.display(),
                                line_number.wrapping_add(1)
                            );
                        }
                    }
                }
            }
        }
    }
    if findings != 0 {
        return Err(format!("hw-lint: {findings} findings").into());
    }
    println!("hw-lint: ok (no kernel sources with forbidden constructs)");
    Ok(())
}
