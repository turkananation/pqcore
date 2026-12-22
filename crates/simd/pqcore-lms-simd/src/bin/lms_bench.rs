//! Deterministic Callgrind benchmark for the LMS/LM-OTS four-way backend.
//!
//! Usage:
//!
//! - `lms_bench callgrind [filter]` re-executes each case under
//!   `valgrind --tool=callgrind --collect-atstart=no --toggle-collect=<case>`
//!   and prints deterministic instruction/branch counts for the measured case
//!   body only.
//! - `lms_bench count <case>` runs one case once; used by the Callgrind
//!   driver.
//! - `lms_bench list` prints case names and repetition counts.
//!
//! Callgrind counts are deterministic for a fixed binary and input, but they
//! are dynamic evidence for the executed paths, not a proof and not a
//! side-channel claim.

use std::hint::black_box;
use std::path::Path;
use std::process::{Command, ExitCode};

use pqcore_lms::kernel::{LmsKernel, PortableLmsKernel};
use pqcore_lms::params::{LmOtsParams, LmsHash};
use pqcore_lms_simd::SimdLmsKernel;

const CHAINS: usize = 67;
const REPETITIONS: u32 = 100;

/// One benchmark case.
struct Case {
    name: &'static str,
    /// Name of the measured function, used as the Callgrind toggle pattern.
    symbol: &'static str,
    run: fn(u32) -> u64,
}

fn xorshift(value: &mut u64) -> u64 {
    let mut state = *value;
    state ^= state.wrapping_shl(13);
    state ^= state.wrapping_shr(7);
    state ^= state.wrapping_shl(17);
    *value = state;
    state
}

fn chain<B: LmsKernel>(backend: &B, params: LmOtsParams, repetitions: u32) -> u64 {
    let n = params.n();
    let id = [0x5A_u8; 16];
    let chains: Vec<u16> = (0..CHAINS)
        .map(|index| u16::try_from(index % 5).unwrap_or(0))
        .collect();
    let starts: Vec<u8> = (0..CHAINS)
        .map(|index| u8::try_from(index % 8).unwrap_or(0))
        .collect();
    let steps: Vec<u8> = (0..CHAINS)
        .map(|index| u8::try_from(index.wrapping_rem(4).wrapping_add(4)).unwrap_or(0))
        .collect();
    let mut values = vec![0_u8; CHAINS.saturating_mul(n)];
    let mut checksum = 0_u64;
    for _ in 0..repetitions {
        values.fill(0x33);
        if backend
            .chain_batch(params, &id, 1, &chains, &starts, &steps, &mut values)
            .is_err()
        {
            return 0;
        }
        checksum ^= u64::from(values.first().copied().unwrap_or(0));
    }
    checksum
}

fn tree<B: LmsKernel>(backend: &B, params: LmOtsParams, repetitions: u32) -> u64 {
    let n = params.n();
    let count = 8_usize;
    let id = [0xA5_u8; 16];
    let mut children = vec![0_u8; count.saturating_mul(n).saturating_mul(2)];
    let mut state = 0x1234_5678_u64;
    for byte in &mut children {
        *byte = u8::try_from(xorshift(&mut state) & 0xFF).unwrap_or(0);
    }
    let nodes: Vec<u32> = (0..count)
        .map(|index| u32::try_from(index).unwrap_or(0))
        .collect();
    let domains: Vec<u16> = (0..count)
        .map(|index| if index % 2 == 0 { 3 } else { 4 })
        .collect();
    let mut outputs = vec![0_u8; count.saturating_mul(n)];
    let mut checksum = 0_u64;
    for _ in 0..repetitions {
        if backend
            .tree_hash_batch(params, &id, &nodes, &domains, &children, &mut outputs)
            .is_err()
        {
            return 0;
        }
        checksum ^= u64::from(outputs.first().copied().unwrap_or(0));
    }
    checksum
}

#[inline(never)]
fn case_chain_sha256_portable(repetitions: u32) -> u64 {
    chain(
        &PortableLmsKernel::new(),
        LmOtsParams::new(LmsHash::Sha256, 4),
        repetitions,
    )
}

#[inline(never)]
fn case_chain_sha256_simd(repetitions: u32) -> u64 {
    chain(
        &SimdLmsKernel::new(),
        LmOtsParams::new(LmsHash::Sha256, 4),
        repetitions,
    )
}

#[inline(never)]
fn case_chain_shake256_portable(repetitions: u32) -> u64 {
    chain(
        &PortableLmsKernel::new(),
        LmOtsParams::new(LmsHash::Shake256, 4),
        repetitions,
    )
}

#[inline(never)]
fn case_chain_shake256_simd(repetitions: u32) -> u64 {
    chain(
        &SimdLmsKernel::new(),
        LmOtsParams::new(LmsHash::Shake256, 4),
        repetitions,
    )
}

#[inline(never)]
fn case_tree_sha256_portable(repetitions: u32) -> u64 {
    tree(
        &PortableLmsKernel::new(),
        LmOtsParams::new(LmsHash::Sha256, 4),
        repetitions,
    )
}

#[inline(never)]
fn case_tree_sha256_simd(repetitions: u32) -> u64 {
    tree(
        &SimdLmsKernel::new(),
        LmOtsParams::new(LmsHash::Sha256, 4),
        repetitions,
    )
}

#[inline(never)]
fn case_tree_shake256_portable(repetitions: u32) -> u64 {
    tree(
        &PortableLmsKernel::new(),
        LmOtsParams::new(LmsHash::Shake256, 4),
        repetitions,
    )
}

#[inline(never)]
fn case_tree_shake256_simd(repetitions: u32) -> u64 {
    tree(
        &SimdLmsKernel::new(),
        LmOtsParams::new(LmsHash::Shake256, 4),
        repetitions,
    )
}

const CASES: &[Case] = &[
    Case {
        name: "lms-chain-sha256-portable",
        symbol: "case_chain_sha256_portable",
        run: case_chain_sha256_portable,
    },
    Case {
        name: "lms-chain-sha256-simd",
        symbol: "case_chain_sha256_simd",
        run: case_chain_sha256_simd,
    },
    Case {
        name: "lms-chain-shake256-portable",
        symbol: "case_chain_shake256_portable",
        run: case_chain_shake256_portable,
    },
    Case {
        name: "lms-chain-shake256-simd",
        symbol: "case_chain_shake256_simd",
        run: case_chain_shake256_simd,
    },
    Case {
        name: "lms-tree-sha256-portable",
        symbol: "case_tree_sha256_portable",
        run: case_tree_sha256_portable,
    },
    Case {
        name: "lms-tree-sha256-simd",
        symbol: "case_tree_sha256_simd",
        run: case_tree_sha256_simd,
    },
    Case {
        name: "lms-tree-shake256-portable",
        symbol: "case_tree_shake256_portable",
        run: case_tree_shake256_portable,
    },
    Case {
        name: "lms-tree-shake256-simd",
        symbol: "case_tree_shake256_simd",
        run: case_tree_shake256_simd,
    },
];

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("lms_bench: {message}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<(), String> {
    let mut arguments = std::env::args().skip(1);
    let command = arguments
        .next()
        .unwrap_or_else(|| String::from("callgrind"));
    let filter = arguments.next();
    match command.as_str() {
        "callgrind" => run_callgrind(&select(filter.as_deref())),
        "count" => {
            let name = filter.ok_or("count requires a case name")?;
            run_count(&name)
        }
        "list" => {
            for case in CASES {
                println!("{} reps={}", case.name, REPETITIONS);
            }
            Ok(())
        }
        _ => {
            println!("usage: lms_bench <callgrind|list|count> [case-name]");
            Ok(())
        }
    }
}

fn select(filter: Option<&str>) -> Vec<&'static Case> {
    CASES
        .iter()
        .filter(|case| match filter {
            Some(needle) => case.name.contains(needle),
            None => true,
        })
        .collect()
}

fn run_count(name: &str) -> Result<(), String> {
    let case = CASES
        .iter()
        .find(|case| case.name == name)
        .ok_or_else(|| format!("unknown case `{name}`"))?;
    black_box((case.run)(REPETITIONS));
    Ok(())
}

fn run_callgrind(cases: &[&Case]) -> Result<(), String> {
    if Command::new("valgrind").arg("--version").output().is_err() {
        return Err(String::from("valgrind is required for callgrind mode"));
    }
    let executable = std::env::current_exe().map_err(|error| error.to_string())?;
    println!("| case | Ir | Bc | Bi |");
    println!("| --- | ---: | ---: | ---: |");
    for case in cases {
        let (instructions, branches, indirect) = callgrind_counts(case, &executable)?;
        println!(
            "| `{}` | {instructions} | {branches} | {indirect} |",
            case.name
        );
    }
    println!();
    println!("Callgrind counts are deterministic instructions/branches for the measured");
    println!("case body only. They are dynamic evidence for these inputs, not a proof.");
    Ok(())
}

fn callgrind_counts(case: &Case, executable: &Path) -> Result<(u64, u64, u64), String> {
    let output_dir = Path::new("target/lms-callgrind");
    std::fs::create_dir_all(output_dir).map_err(|error| error.to_string())?;
    let file = output_dir.join(format!("{}.callgrind", case.name));
    let status = Command::new("valgrind")
        .args([
            "--tool=callgrind",
            "--branch-sim=yes",
            "--collect-atstart=no",
        ])
        .arg(format!("--toggle-collect=*{}*", case.symbol))
        .arg(format!("--callgrind-out-file={}", file.display()))
        .arg(executable)
        .args(["count", case.name])
        .status()
        .map_err(|error| error.to_string())?;
    if !status.success() {
        return Err(format!("callgrind run failed for `{}`", case.name));
    }
    summary(&file).ok_or_else(|| format!("missing callgrind summary for `{}`", case.name))
}

fn summary(path: &Path) -> Option<(u64, u64, u64)> {
    let text = std::fs::read_to_string(path).ok()?;
    let mut events: Vec<&str> = Vec::new();
    let mut totals: Vec<u64> = Vec::new();
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("events:") {
            events = rest.split_whitespace().collect();
        }
        if let Some(rest) = line.strip_prefix("summary:") {
            totals = rest
                .split_whitespace()
                .filter_map(|value| value.parse::<u64>().ok())
                .collect();
        }
    }
    let find = |name: &str| {
        events
            .iter()
            .position(|event| *event == name)
            .and_then(|position| totals.get(position).copied())
            .unwrap_or(0)
    };
    Some((find("Ir"), find("Bc"), find("Bi")))
}
