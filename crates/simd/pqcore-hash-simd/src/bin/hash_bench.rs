//! Deterministic Callgrind benchmark for the four-way SHA-2 backend.
//!
//! Usage:
//!
//! - `hash_bench callgrind [filter]` re-executes each case under
//!   `valgrind --tool=callgrind --collect-atstart=no --toggle-collect=<case>`
//!   and prints deterministic instruction/branch counts for the measured case
//!   body only.
//! - `hash_bench count <case>` runs one case once; used by the Callgrind
//!   driver.
//! - `hash_bench list` prints case names and repetition counts.
//!
//! Callgrind counts are deterministic for a fixed binary and input, but they
//! are dynamic evidence for the executed paths, not a proof and not a
//! side-channel claim.

use std::hint::black_box;
use std::path::Path;
use std::process::{Command, ExitCode};

use pqcore_hash::multibuffer::{LANES, MultibufferHash, PortableMultibuffer};
use pqcore_hash_simd::SimdMultibuffer;

const MESSAGE_BYTES: usize = 1024;

/// One benchmark case.
struct Case {
    name: &'static str,
    /// Name of the measured function, used as the Callgrind toggle pattern.
    symbol: &'static str,
    /// Case invocations per sample.
    repetitions: u32,
    run: fn(u32) -> u64,
}

fn message() -> [u8; MESSAGE_BYTES] {
    [0x5A_u8; MESSAGE_BYTES]
}

fn checksum_word(bytes: &[u8]) -> u64 {
    bytes
        .first_chunk::<8>()
        .map(|chunk| u64::from_le_bytes(*chunk))
        .unwrap_or(0)
}

fn sha256_multibuffer<B: MultibufferHash>(backend: &B, repetitions: u32) -> u64 {
    let input = message();
    let parts: [&[u8]; 1] = [&input];
    let messages: [&[&[u8]]; LANES] = [&parts; LANES];
    let mut checksum = 0_u64;
    for _ in 0..repetitions {
        let mut outputs = [[0_u8; 32]; LANES];
        let refs: [&mut [u8]; LANES] = outputs.each_mut().map(|output| output.as_mut_slice());
        if backend.sha256(messages, refs).is_err() {
            return 0;
        }
        for output in &outputs {
            checksum ^= checksum_word(output);
        }
    }
    checksum
}

fn sha512_multibuffer<B: MultibufferHash>(backend: &B, repetitions: u32) -> u64 {
    let input = message();
    let parts: [&[u8]; 1] = [&input];
    let messages: [&[&[u8]]; LANES] = [&parts; LANES];
    let mut checksum = 0_u64;
    for _ in 0..repetitions {
        let mut outputs = [[0_u8; 64]; LANES];
        let refs: [&mut [u8]; LANES] = outputs.each_mut().map(|output| output.as_mut_slice());
        if backend.sha512(messages, refs).is_err() {
            return 0;
        }
        for output in &outputs {
            checksum ^= checksum_word(output);
        }
    }
    checksum
}

#[inline(never)]
fn case_sha256_mb_portable(repetitions: u32) -> u64 {
    sha256_multibuffer(&PortableMultibuffer, repetitions)
}

#[inline(never)]
fn case_sha256_mb_simd(repetitions: u32) -> u64 {
    sha256_multibuffer(&SimdMultibuffer::new(), repetitions)
}

#[inline(never)]
fn case_sha512_mb_portable(repetitions: u32) -> u64 {
    sha512_multibuffer(&PortableMultibuffer, repetitions)
}

#[inline(never)]
fn case_sha512_mb_simd(repetitions: u32) -> u64 {
    sha512_multibuffer(&SimdMultibuffer::new(), repetitions)
}

const CASES: &[Case] = &[
    Case {
        name: "sha256-mb-portable-1024",
        symbol: "case_sha256_mb_portable",
        repetitions: 200,
        run: case_sha256_mb_portable,
    },
    Case {
        name: "sha256-mb-simd-1024",
        symbol: "case_sha256_mb_simd",
        repetitions: 200,
        run: case_sha256_mb_simd,
    },
    Case {
        name: "sha512-mb-portable-1024",
        symbol: "case_sha512_mb_portable",
        repetitions: 200,
        run: case_sha512_mb_portable,
    },
    Case {
        name: "sha512-mb-simd-1024",
        symbol: "case_sha512_mb_simd",
        repetitions: 200,
        run: case_sha512_mb_simd,
    },
];

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("hash_bench: {message}");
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
                println!("{} reps={}", case.name, case.repetitions);
            }
            Ok(())
        }
        _ => {
            println!("usage: hash_bench <callgrind|list|count> [case-name]");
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
    black_box((case.run)(case.repetitions));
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
    let output_dir = Path::new("target/hash-callgrind");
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
