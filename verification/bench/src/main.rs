//! Reproducible benchmark harness for PQCore polynomial kernels and full
//! ML-DSA/ML-KEM operations.
//!
//! Two modes:
//!
//! - `wall`: in-process wall-clock timing with warmup, repeated batches, and a
//!   distribution-free order-statistic confidence interval for the median.
//! - `callgrind`: deterministic instruction/branch counts. Each case is
//!   re-executed under `valgrind --tool=callgrind --collect-atstart=no`, and the
//!   measurement window is toggled through the Valgrind client-request shim,
//!   so case setup is excluded.
//!
//! Wall-clock numbers are noisy and are not a side-channel claim. Callgrind
//! counts are deterministic for a fixed binary and input but remain dynamic
//! evidence for the executed paths, not a proof.

mod cases;

use std::hint::black_box;
use std::path::Path;
use std::process::{Command, ExitCode};
use std::time::Instant;

/// One benchmark case: a named measurement with a fixed repetition count.
pub struct Case {
    /// Unique case name used on the command line and in the output tables.
    pub name: String,
    /// Number of measured operations per sample.
    pub repetitions: u32,
    /// Runs `repetitions` operations and returns a checksum of the output.
    pub run: Box<dyn Fn(u32) -> u64>,
}

unsafe extern "C" {
    fn pqcore_ct_counts_start();
    fn pqcore_ct_counts_stop();
}

/// Opens the Callgrind collection window; a no-op outside Valgrind.
pub(crate) fn counts_start() {
    // SAFETY: the shim only issues Valgrind client requests.
    unsafe { pqcore_ct_counts_start() }
}

/// Closes the Callgrind collection window; a no-op outside Valgrind.
pub(crate) fn counts_stop() {
    // SAFETY: the shim only issues Valgrind client requests.
    unsafe { pqcore_ct_counts_stop() }
}

const WARMUP: usize = 3;
const SAMPLES: usize = 25;

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("bench: {message}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<(), String> {
    let mut arguments = std::env::args().skip(1);
    let command = arguments.next().unwrap_or_else(|| String::from("help"));
    let filter = arguments.next();
    match command.as_str() {
        "wall" => {
            let cases = cases::all();
            run_wall(&select(&cases, filter.as_deref()));
            Ok(())
        }
        "callgrind" => {
            let cases = cases::all();
            run_callgrind(&select(&cases, filter.as_deref()))
        }
        "count" => {
            let name = filter.ok_or("count requires a case name")?;
            count_once(&name)
        }
        "list" => {
            for case in cases::all() {
                println!("{} reps={}", case.name, case.repetitions);
            }
            Ok(())
        }
        _ => {
            println!("usage: pqcore-bench <wall|callgrind|list|count> [case-name-filter]");
            Ok(())
        }
    }
}

fn select<'a>(cases: &'a [Case], filter: Option<&str>) -> Vec<&'a Case> {
    cases
        .iter()
        .filter(|case| match filter {
            Some(needle) => case.name.contains(needle),
            None => true,
        })
        .collect()
}

fn count_once(name: &str) -> Result<(), String> {
    let cases = cases::all();
    let case = cases
        .iter()
        .find(|case| case.name == name)
        .ok_or_else(|| format!("unknown case `{name}`"))?;
    black_box((case.run)(case.repetitions));
    Ok(())
}

fn run_wall(cases: &[&Case]) {
    print_environment();
    println!("| case | median ns/op | 95% interval ns/op | samples |");
    println!("| --- | ---: | ---: | ---: |");
    for case in cases {
        for _ in 0..WARMUP {
            black_box((case.run)(case.repetitions));
        }
        let mut samples = Vec::with_capacity(SAMPLES);
        for _ in 0..SAMPLES {
            let start = Instant::now();
            black_box((case.run)(case.repetitions));
            let elapsed = start.elapsed().as_secs_f64();
            samples.push(elapsed / f64::from(case.repetitions));
        }
        samples.sort_by(f64::total_cmp);
        let median = samples.get(samples.len() / 2).copied().unwrap_or(0.0);
        let (low, high) = median_interval(&samples);
        println!(
            "| `{}` | {:.1} | {:.1} - {:.1} | {} |",
            case.name,
            median * 1e9,
            low * 1e9,
            high * 1e9,
            SAMPLES
        );
    }
    println!();
    println!("Wall-clock numbers are noisy. The interval is a distribution-free");
    println!("order-statistic 95% interval for the median, not a side-channel claim.");
}

fn run_callgrind(cases: &[&Case]) -> Result<(), String> {
    if Command::new("valgrind").arg("--version").output().is_err() {
        return Err(String::from("valgrind is required for callgrind mode"));
    }
    let executable = std::env::current_exe().map_err(|error| error.to_string())?;
    let output_dir = Path::new("target/bench-callgrind");
    std::fs::create_dir_all(output_dir).map_err(|error| error.to_string())?;
    print_environment();
    println!("| case | Ir | Bc | Bi | Ir/op |");
    println!("| --- | ---: | ---: | ---: | ---: |");
    for case in cases {
        let file = output_dir.join(format!("{}.callgrind", case.name));
        let status = Command::new("valgrind")
            .args([
                "--tool=callgrind",
                "--collect-atstart=no",
                "--branch-sim=yes",
            ])
            .arg(format!("--callgrind-out-file={}", file.display()))
            .arg(&executable)
            .args(["count", &case.name])
            .status()
            .map_err(|error| error.to_string())?;
        if !status.success() {
            return Err(format!("callgrind run failed for `{}`", case.name));
        }
        let (instructions, branches, indirect) = summary(&file)
            .ok_or_else(|| format!("missing callgrind summary for `{}`", case.name))?;
        println!(
            "| `{}` | {instructions} | {branches} | {indirect} | {} |",
            case.name,
            instructions / u64::from(case.repetitions)
        );
    }
    println!();
    println!("Callgrind counts are deterministic instructions/branches for the measured");
    println!("region only. They are dynamic evidence for these inputs, not a proof.");
    Ok(())
}

fn print_environment() {
    let rustc = Command::new("rustc")
        .arg("--version")
        .output()
        .ok()
        .and_then(|output| String::from_utf8(output.stdout).ok())
        .map(|text| text.trim().to_owned())
        .unwrap_or_else(|| String::from("rustc unavailable"));
    let date = Command::new("date")
        .args(["-u", "+%Y-%m-%dT%H:%M:%SZ"])
        .output()
        .ok()
        .and_then(|output| String::from_utf8(output.stdout).ok())
        .map(|text| text.trim().to_owned())
        .unwrap_or_else(|| String::from("date unavailable"));
    println!("host: {} {}", std::env::consts::OS, std::env::consts::ARCH);
    println!("cpu: {}", cpu_model());
    println!("toolchain: {rustc}");
    println!("date: {date}");
    println!();
}

fn cpu_model() -> String {
    let text = std::fs::read_to_string("/proc/cpuinfo").unwrap_or_default();
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("model name")
            && let Some((_, value)) = rest.split_once(':')
        {
            return value.trim().to_owned();
        }
    }
    String::from("unknown")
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

/// Distribution-free confidence interval for the median from order statistics.
///
/// Picks the tightest symmetric rank interval whose exact binomial coverage is
/// at least 95%.
fn median_interval(sorted: &[f64]) -> (f64, f64) {
    let length = sorted.len();
    if length == 0 {
        return (0.0, 0.0);
    }
    for rank in 1..=length / 2 {
        let coverage = 1.0 - 2.0 * binomial_cdf(length, 0.5, rank - 1);
        if coverage >= 0.95 {
            let low = sorted.get(rank - 1).copied().unwrap_or(0.0);
            let high = sorted.get(length - rank).copied().unwrap_or(0.0);
            return (low, high);
        }
    }
    let low = sorted.first().copied().unwrap_or(0.0);
    let high = sorted.last().copied().unwrap_or(0.0);
    (low, high)
}

fn binomial_cdf(trials: usize, probability: f64, successes: usize) -> f64 {
    if successes >= trials {
        return 1.0;
    }
    let failure = 1.0 - probability;
    let exponent = i32::try_from(trials).unwrap_or(i32::MAX);
    let mut term = failure.powi(exponent);
    let mut total = term;
    for index in 0..successes {
        let numerator = f64::from(u32::try_from(trials - index).unwrap_or(u32::MAX));
        let denominator = f64::from(u32::try_from(index + 1).unwrap_or(u32::MAX));
        term *= numerator / denominator * probability / failure;
        total += term;
    }
    total.min(1.0)
}
