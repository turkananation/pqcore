//! Deterministic benchmark for Keccak and the SP 800-185 constructions.
//!
//! Usage:
//!
//! - `keccak_bench wall [filter]` runs warmup plus 25 timed samples and prints
//!   median nanoseconds per operation.
//! - `keccak_bench callgrind [filter]` re-executes each case under
//!   `valgrind --tool=callgrind --collect-atstart=no --toggle-collect=<case>`
//!   and prints deterministic instruction/branch counts for the measured case
//!   body only.
//! - `keccak_bench gate` measures the scalar and x4 permutation cases and fails
//!   when x4 is not strictly cheaper per state, printing the ratio.
//! - `keccak_bench list` prints case names and repetition counts.
//! - `keccak_bench count <case>` runs one case once; used by the Callgrind
//!   driver.
//!
//! Wall-clock numbers are noisy and are not a side-channel claim. Callgrind
//! counts are deterministic for a fixed binary and input, but they are
//! dynamic evidence for the executed paths, not a proof.

use std::hint::black_box;
use std::path::Path;
use std::process::{Command, ExitCode};
use std::time::Instant;

use pqcore_hash::keccak::{State, keccak_f1600};
use pqcore_hash::multibuffer::{MultibufferHash, PortableMultibuffer};
use pqcore_hash::{
    CShake, KeccakKernel, Kmac, ParallelHash, SHAKE128_RATE, SHAKE256_RATE, TupleHash,
};
use pqcore_keccak_simd::SimdKeccakKernel;

const WARMUP: usize = 3;
const SAMPLES: usize = 25;
const MESSAGE_BYTES: usize = 1024;

/// One benchmark case.
struct Case {
    name: &'static str,
    /// Name of the measured function, used as the Callgrind toggle pattern.
    symbol: &'static str,
    /// Case invocations per sample.
    repetitions: u32,
    /// Independent operations per invocation (states for Keccak, one hash).
    operations: u32,
    run: fn(u32) -> u64,
}

fn seed_state(scale: u64) -> State {
    core::array::from_fn(|index| {
        u64::try_from(index.wrapping_add(1))
            .unwrap_or(0)
            .wrapping_mul(scale)
    })
}

fn checksum_word(state: &State) -> u64 {
    state.first().copied().unwrap_or(0)
}

fn hex_word(bytes: &[u8]) -> u64 {
    bytes
        .first_chunk::<8>()
        .map(|chunk| u64::from_le_bytes(*chunk))
        .unwrap_or(0)
}

#[inline(never)]
fn case_keccak_scalar(repetitions: u32) -> u64 {
    let mut state = seed_state(0x0102_0304_0506_0708);
    let mut checksum = 0_u64;
    for _ in 0..repetitions {
        keccak_f1600(&mut state);
        checksum ^= checksum_word(&state);
    }
    checksum
}

#[inline(never)]
fn case_keccak_x2(repetitions: u32) -> u64 {
    let kernel = SimdKeccakKernel::new();
    let mut first = seed_state(3);
    let mut second = seed_state(5);
    let mut checksum = 0_u64;
    for _ in 0..repetitions {
        if kernel.permute_x2([&mut first, &mut second]).is_err() {
            return 0;
        }
        checksum ^= checksum_word(&first) ^ checksum_word(&second);
    }
    checksum
}

#[inline(never)]
fn case_keccak_x4(repetitions: u32) -> u64 {
    let kernel = SimdKeccakKernel::new();
    let mut states = [
        seed_state(7),
        seed_state(11),
        seed_state(13),
        seed_state(17),
    ];
    let mut checksum = 0_u64;
    for _ in 0..repetitions {
        let [first, second, third, fourth] = states.each_mut();
        if kernel.permute_x4([first, second, third, fourth]).is_err() {
            return 0;
        }
        for state in &states {
            checksum ^= checksum_word(state);
        }
    }
    checksum
}

/// Four-lane SHAKE256 over one 1024-byte message per lane.
fn shake256_multibuffer<B: MultibufferHash>(backend: &B, repetitions: u32) -> u64 {
    let input = message();
    let parts: [&[u8]; 1] = [&input];
    let messages: [&[&[u8]]; 4] = [&parts; 4];
    let mut checksum = 0_u64;
    for _ in 0..repetitions {
        let mut outputs = [[0_u8; 32]; 4];
        let refs: [&mut [u8]; 4] = outputs.each_mut().map(|output| output.as_mut_slice());
        if backend.shake256(messages, refs).is_err() {
            return 0;
        }
        for output in &outputs {
            checksum ^= hex_word(output);
        }
    }
    checksum
}

#[inline(never)]
fn case_shake256_mb_portable(repetitions: u32) -> u64 {
    shake256_multibuffer(&PortableMultibuffer, repetitions)
}

#[inline(never)]
fn case_shake256_mb_simd(repetitions: u32) -> u64 {
    shake256_multibuffer(&SimdKeccakKernel::new(), repetitions)
}

fn message() -> [u8; MESSAGE_BYTES] {
    [0x5A_u8; MESSAGE_BYTES]
}

#[inline(never)]
fn case_cshake128(repetitions: u32) -> u64 {
    let input = message();
    let mut checksum = 0_u64;
    for _ in 0..repetitions {
        let Ok(mut hasher) = CShake::cshake128(b"", b"bench") else {
            return 0;
        };
        if hasher.update(&input).is_err() {
            return 0;
        }
        let mut out = [0_u8; 32];
        if hasher.squeeze(&mut out).is_err() {
            return 0;
        }
        checksum ^= hex_word(&out);
    }
    checksum
}

#[inline(never)]
fn case_cshake256(repetitions: u32) -> u64 {
    let input = message();
    let mut checksum = 0_u64;
    for _ in 0..repetitions {
        let Ok(mut hasher) = CShake::cshake256(b"", b"bench") else {
            return 0;
        };
        if hasher.update(&input).is_err() {
            return 0;
        }
        let mut out = [0_u8; 64];
        if hasher.squeeze(&mut out).is_err() {
            return 0;
        }
        checksum ^= hex_word(&out);
    }
    checksum
}

#[inline(never)]
fn case_kmac128(repetitions: u32) -> u64 {
    let input = message();
    let key = [0x40_u8; 32];
    let mut checksum = 0_u64;
    for _ in 0..repetitions {
        let Ok(mut hasher) = Kmac::kmac128(&key, b"bench") else {
            return 0;
        };
        if hasher.update(&input).is_err() {
            return 0;
        }
        let mut out = [0_u8; 32];
        if hasher.finalize(&mut out).is_err() {
            return 0;
        }
        checksum ^= hex_word(&out);
    }
    checksum
}

#[inline(never)]
fn case_kmac256(repetitions: u32) -> u64 {
    let input = message();
    let key = [0x40_u8; 32];
    let mut checksum = 0_u64;
    for _ in 0..repetitions {
        let Ok(mut hasher) = Kmac::kmac256(&key, b"bench") else {
            return 0;
        };
        if hasher.update(&input).is_err() {
            return 0;
        }
        let mut out = [0_u8; 64];
        if hasher.finalize(&mut out).is_err() {
            return 0;
        }
        checksum ^= hex_word(&out);
    }
    checksum
}

#[inline(never)]
fn case_tuplehash128(repetitions: u32) -> u64 {
    let element = [0x3C_u8; 128];
    let mut checksum = 0_u64;
    for _ in 0..repetitions {
        let Ok(mut hasher) = TupleHash::tuple_hash128(b"bench") else {
            return 0;
        };
        for _ in 0..8 {
            if hasher.update(&element).is_err() {
                return 0;
            }
        }
        let mut out = [0_u8; 32];
        if hasher.finalize(&mut out).is_err() {
            return 0;
        }
        checksum ^= hex_word(&out);
    }
    checksum
}

#[inline(never)]
fn case_tuplehash256(repetitions: u32) -> u64 {
    let element = [0x3C_u8; 128];
    let mut checksum = 0_u64;
    for _ in 0..repetitions {
        let Ok(mut hasher) = TupleHash::tuple_hash256(b"bench") else {
            return 0;
        };
        for _ in 0..8 {
            if hasher.update(&element).is_err() {
                return 0;
            }
        }
        let mut out = [0_u8; 64];
        if hasher.finalize(&mut out).is_err() {
            return 0;
        }
        checksum ^= hex_word(&out);
    }
    checksum
}

#[inline(never)]
fn case_parallelhash128(repetitions: u32) -> u64 {
    let input = message();
    let mut checksum = 0_u64;
    for _ in 0..repetitions {
        let Ok(mut hasher) = ParallelHash::parallel_hash128(64, b"bench") else {
            return 0;
        };
        if hasher.update(&input).is_err() {
            return 0;
        }
        let mut out = [0_u8; 32];
        if hasher.finalize(&mut out).is_err() {
            return 0;
        }
        checksum ^= hex_word(&out);
    }
    checksum
}

#[inline(never)]
fn case_parallelhash256(repetitions: u32) -> u64 {
    let input = message();
    let mut checksum = 0_u64;
    for _ in 0..repetitions {
        let Ok(mut hasher) = ParallelHash::parallel_hash256(64, b"bench") else {
            return 0;
        };
        if hasher.update(&input).is_err() {
            return 0;
        }
        let mut out = [0_u8; 64];
        if hasher.finalize(&mut out).is_err() {
            return 0;
        }
        checksum ^= hex_word(&out);
    }
    checksum
}

#[inline(never)]
fn case_parallelhash128_x4(repetitions: u32) -> u64 {
    let input = message();
    let mut checksum = 0_u64;
    for _ in 0..repetitions {
        let Ok(mut hasher) =
            ParallelHash::new_with_kernel(SimdKeccakKernel::new(), SHAKE128_RATE, 64, b"bench")
        else {
            return 0;
        };
        if hasher.update(&input).is_err() {
            return 0;
        }
        let mut out = [0_u8; 32];
        if hasher.finalize(&mut out).is_err() {
            return 0;
        }
        checksum ^= hex_word(&out);
    }
    checksum
}

#[inline(never)]
fn case_parallelhash256_x4(repetitions: u32) -> u64 {
    let input = message();
    let mut checksum = 0_u64;
    for _ in 0..repetitions {
        let Ok(mut hasher) =
            ParallelHash::new_with_kernel(SimdKeccakKernel::new(), SHAKE256_RATE, 64, b"bench")
        else {
            return 0;
        };
        if hasher.update(&input).is_err() {
            return 0;
        }
        let mut out = [0_u8; 64];
        if hasher.finalize(&mut out).is_err() {
            return 0;
        }
        checksum ^= hex_word(&out);
    }
    checksum
}

const CASES: &[Case] = &[
    Case {
        name: "keccak-permute-scalar",
        symbol: "case_keccak_scalar",
        repetitions: 1000,
        operations: 1,
        run: case_keccak_scalar,
    },
    Case {
        name: "keccak-permute-x2",
        symbol: "case_keccak_x2",
        repetitions: 1000,
        operations: 2,
        run: case_keccak_x2,
    },
    Case {
        name: "keccak-permute-x4",
        symbol: "case_keccak_x4",
        repetitions: 1000,
        operations: 4,
        run: case_keccak_x4,
    },
    Case {
        name: "cshake128-1024",
        symbol: "case_cshake128",
        repetitions: 200,
        operations: 1,
        run: case_cshake128,
    },
    Case {
        name: "cshake256-1024",
        symbol: "case_cshake256",
        repetitions: 200,
        operations: 1,
        run: case_cshake256,
    },
    Case {
        name: "kmac128-1024",
        symbol: "case_kmac128",
        repetitions: 200,
        operations: 1,
        run: case_kmac128,
    },
    Case {
        name: "kmac256-1024",
        symbol: "case_kmac256",
        repetitions: 200,
        operations: 1,
        run: case_kmac256,
    },
    Case {
        name: "tuplehash128-8x128",
        symbol: "case_tuplehash128",
        repetitions: 200,
        operations: 1,
        run: case_tuplehash128,
    },
    Case {
        name: "tuplehash256-8x128",
        symbol: "case_tuplehash256",
        repetitions: 200,
        operations: 1,
        run: case_tuplehash256,
    },
    Case {
        name: "parallelhash128-1024x64",
        symbol: "case_parallelhash128",
        repetitions: 100,
        operations: 1,
        run: case_parallelhash128,
    },
    Case {
        name: "parallelhash256-1024x64",
        symbol: "case_parallelhash256",
        repetitions: 100,
        operations: 1,
        run: case_parallelhash256,
    },
    Case {
        name: "parallelhash128-x4-1024x64",
        symbol: "case_parallelhash128_x4",
        repetitions: 100,
        operations: 1,
        run: case_parallelhash128_x4,
    },
    Case {
        name: "parallelhash256-x4-1024x64",
        symbol: "case_parallelhash256_x4",
        repetitions: 100,
        operations: 1,
        run: case_parallelhash256_x4,
    },
    Case {
        name: "shake256-mb-portable-1024",
        symbol: "case_shake256_mb_portable",
        repetitions: 200,
        operations: 1,
        run: case_shake256_mb_portable,
    },
    Case {
        name: "shake256-mb-simd-1024",
        symbol: "case_shake256_mb_simd",
        repetitions: 200,
        operations: 1,
        run: case_shake256_mb_simd,
    },
];

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("keccak_bench: {message}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<(), String> {
    let mut arguments = std::env::args().skip(1);
    let command = arguments.next().unwrap_or_else(|| String::from("wall"));
    let filter = arguments.next();
    match command.as_str() {
        "wall" => {
            run_wall(&select(filter.as_deref()));
            Ok(())
        }
        "callgrind" => run_callgrind(&select(filter.as_deref())),
        "gate" => run_gate(),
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
            println!("usage: keccak_bench <wall|callgrind|list|count> [case-name]");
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
            let operations = f64::from(case.repetitions) * f64::from(case.operations);
            samples.push(elapsed / operations);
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
    print_environment();
    println!("| case | Ir | Bc | Bi | Ir/op |");
    println!("| --- | ---: | ---: | ---: | ---: |");
    for case in cases {
        let (instructions, branches, indirect) = callgrind_counts(case, &executable)?;
        let operations = u64::from(case.repetitions).wrapping_mul(u64::from(case.operations));
        println!(
            "| `{}` | {instructions} | {branches} | {indirect} | {} |",
            case.name,
            instructions.checked_div(operations).unwrap_or(0)
        );
    }
    println!();
    println!("Callgrind counts are deterministic instructions/branches for the measured");
    println!("case body only. They are dynamic evidence for these inputs, not a proof.");
    Ok(())
}

fn callgrind_counts(case: &Case, executable: &Path) -> Result<(u64, u64, u64), String> {
    let output_dir = Path::new("target/keccak-callgrind");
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

/// Fails when the x4 permutation is not strictly cheaper per state than scalar.
///
/// Prints the measured ratio. The 1.5x target is reported but not enforced:
/// the gate only enforces a strict per-state improvement.
fn run_gate() -> Result<(), String> {
    if Command::new("valgrind").arg("--version").output().is_err() {
        return Err(String::from("valgrind is required for gate mode"));
    }
    let executable = std::env::current_exe().map_err(|error| error.to_string())?;
    let scalar = CASES
        .iter()
        .find(|case| case.name == "keccak-permute-scalar")
        .ok_or("missing scalar case")?;
    let quad = CASES
        .iter()
        .find(|case| case.name == "keccak-permute-x4")
        .ok_or("missing x4 case")?;
    let (scalar_ir, _, _) = callgrind_counts(scalar, &executable)?;
    let (quad_ir, _, _) = callgrind_counts(quad, &executable)?;
    let scalar_ops = u64::from(scalar.repetitions).wrapping_mul(u64::from(scalar.operations));
    let quad_ops = u64::from(quad.repetitions).wrapping_mul(u64::from(quad.operations));
    let scalar_per_state = scalar_ir.checked_div(scalar_ops).unwrap_or(0);
    let quad_per_state = quad_ir.checked_div(quad_ops).unwrap_or(0);
    if scalar_per_state == 0 || quad_per_state == 0 {
        return Err(String::from(
            "empty Callgrind counts; build with CARGO_PROFILE_RELEASE_DEBUG=false",
        ));
    }
    println!("keccak gate: scalar {scalar_per_state} Ir/state, x4 {quad_per_state} Ir/state");
    let numerator = f64::from(u32::try_from(scalar_per_state).unwrap_or(u32::MAX));
    let denominator = f64::from(u32::try_from(quad_per_state).unwrap_or(u32::MAX));
    let ratio = numerator / denominator;
    println!("keccak gate: x4 per-state reduction {ratio:.3}x");
    if quad_per_state >= scalar_per_state {
        return Err(format!(
            "keccak gate failed: x4 {quad_per_state} Ir/state is not below scalar {scalar_per_state} Ir/state"
        ));
    }
    if ratio < 1.5 {
        println!("keccak gate: 1.5x target not met ({ratio:.3}x)");
    }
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
        let coverage = 1.0 - 2.0 * binomial_cdf(length, 0.5, rank.wrapping_sub(1));
        if coverage >= 0.95 {
            let low = sorted.get(rank.wrapping_sub(1)).copied().unwrap_or(0.0);
            let high = sorted
                .get(length.wrapping_sub(rank))
                .copied()
                .unwrap_or(0.0);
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
        let numerator = f64::from(u32::try_from(trials.wrapping_sub(index)).unwrap_or(u32::MAX));
        let denominator = f64::from(u32::try_from(index.wrapping_add(1)).unwrap_or(u32::MAX));
        term *= numerator / denominator * probability / failure;
        total += term;
    }
    total.min(1.0)
}
