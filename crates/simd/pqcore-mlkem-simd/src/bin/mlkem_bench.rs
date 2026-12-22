//! Deterministic benchmark and Callgrind gate for the ML-KEM polynomial kernel.
//!
//! Usage:
//!
//! - `mlkem_bench wall [filter]` runs warmup plus 25 timed samples.
//! - `mlkem_bench callgrind [filter]` re-executes each case under
//!   `valgrind --tool=callgrind --collect-atstart=no --toggle-collect=<case>`
//!   and prints deterministic instruction/branch counts for the case body.
//! - `mlkem_bench gate` runs the portable and AVX2 variant of every operation
//!   under Callgrind and fails when the accelerated variant is not cheaper in
//!   instructions or uses more conditional branches.
//! - `mlkem_bench list` prints case names and repetition counts.
//! - `mlkem_bench count <case>` runs one case once; used by the driver.
//!
//! Callgrind counts are deterministic for a fixed binary and input, but they
//! are dynamic evidence for the executed paths, not a proof and not a
//! side-channel claim. Wall-clock numbers are noisy.

use std::hint::black_box;
use std::path::Path;
use std::process::{Command, ExitCode};
use std::time::Instant;

use pqcore_math::mlkem::{N, Poly, Q};
use pqcore_math::{MlKemKernel, PortableMlKemKernel};
use pqcore_mlkem_simd::SimdMlKemKernel;

const WARMUP: usize = 3;
const SAMPLES: usize = 25;
const REPETITIONS: u32 = 100;

/// One benchmark case.
struct Case {
    name: &'static str,
    /// Name of the measured function, used as the Callgrind toggle pattern.
    symbol: &'static str,
    repetitions: u32,
    run: fn(u32) -> u64,
}

fn input_poly(seed: u32) -> Poly {
    let mut poly = [0_u16; N];
    for (index, slot) in poly.iter_mut().enumerate() {
        let index = u32::try_from(index).unwrap_or(0);
        let value = index.wrapping_mul(7).wrapping_add(seed.wrapping_mul(13));
        *slot = u16::try_from(value % u32::from(Q)).unwrap_or(0);
    }
    poly
}

fn checksum(poly: &Poly) -> u64 {
    poly.iter()
        .fold(0_u64, |accumulator, value| accumulator ^ u64::from(*value))
}

fn ntt_work<K: MlKemKernel>(kernel: &K, repetitions: u32) -> u64 {
    let mut poly = input_poly(1);
    let mut accumulator = 0_u64;
    for _ in 0..repetitions {
        if kernel.ntt(&mut poly).is_err() {
            return 0;
        }
        accumulator ^= checksum(&poly);
    }
    accumulator
}

fn inv_ntt_work<K: MlKemKernel>(kernel: &K, repetitions: u32) -> u64 {
    let mut poly = input_poly(2);
    let mut accumulator = 0_u64;
    for _ in 0..repetitions {
        if kernel.inv_ntt(&mut poly).is_err() {
            return 0;
        }
        accumulator ^= checksum(&poly);
    }
    accumulator
}

fn base_mul_add_work<K: MlKemKernel>(kernel: &K, repetitions: u32) -> u64 {
    let left = input_poly(3);
    let right = input_poly(4);
    let mut poly = [0_u16; N];
    let mut accumulator = 0_u64;
    for _ in 0..repetitions {
        if kernel.base_mul_add(&mut poly, &left, &right).is_err() {
            return 0;
        }
        accumulator ^= checksum(&poly);
    }
    accumulator
}

fn reduce_work<K: MlKemKernel>(kernel: &K, repetitions: u32) -> u64 {
    let mut poly = input_poly(5);
    let mut accumulator = 0_u64;
    for _ in 0..repetitions {
        if kernel.reduce(&mut poly).is_err() {
            return 0;
        }
        accumulator ^= checksum(&poly);
    }
    accumulator
}

fn add_work<K: MlKemKernel>(kernel: &K, repetitions: u32) -> u64 {
    let mut poly = input_poly(6);
    let addend = input_poly(7);
    let mut accumulator = 0_u64;
    for _ in 0..repetitions {
        if kernel.add_assign(&mut poly, &addend).is_err() {
            return 0;
        }
        accumulator ^= checksum(&poly);
    }
    accumulator
}

fn sub_work<K: MlKemKernel>(kernel: &K, repetitions: u32) -> u64 {
    let mut poly = input_poly(8);
    let subtrahend = input_poly(9);
    let mut accumulator = 0_u64;
    for _ in 0..repetitions {
        if kernel.sub_assign(&mut poly, &subtrahend).is_err() {
            return 0;
        }
        accumulator ^= checksum(&poly);
    }
    accumulator
}

fn sample_cbd_work<K: MlKemKernel>(kernel: &K, repetitions: u32) -> u64 {
    let mut bytes = [0_u8; 192];
    for (index, slot) in bytes.iter_mut().enumerate() {
        *slot = u8::try_from(index.wrapping_mul(53).wrapping_add(7) & 0xFF).unwrap_or(0);
    }
    let input = bytes.get(..192).unwrap_or_default();
    let mut poly = [0_u16; N];
    let mut accumulator = 0_u64;
    for _ in 0..repetitions {
        if kernel.sample_cbd(input, 3, &mut poly).is_err() {
            return 0;
        }
        accumulator ^= checksum(&poly);
    }
    accumulator
}

/// The trailing salt keeps the two case functions distinct even when the
/// backend delegates to the identical portable code (`sample_cbd`), so linker
/// identical-code folding cannot merge away one of the Callgrind toggles.
macro_rules! backend_cases {
    ($($work:ident => ($portable:ident, $simd:ident, $salt:expr)),* $(,)?) => {
        $(
            #[inline(never)]
            fn $portable(repetitions: u32) -> u64 {
                $work(&PortableMlKemKernel::new(), repetitions) ^ $salt
            }

            #[inline(never)]
            fn $simd(repetitions: u32) -> u64 {
                $work(&SimdMlKemKernel::new(), repetitions) ^ ($salt ^ 1)
            }
        )*
    };
}

backend_cases! {
    ntt_work => (case_ntt_portable, case_ntt_simd, 0x01),
    inv_ntt_work => (case_inv_ntt_portable, case_inv_ntt_simd, 0x03),
    base_mul_add_work => (case_base_mul_add_portable, case_base_mul_add_simd, 0x05),
    reduce_work => (case_reduce_portable, case_reduce_simd, 0x07),
    add_work => (case_add_portable, case_add_simd, 0x09),
    sub_work => (case_sub_portable, case_sub_simd, 0x0B),
    sample_cbd_work => (case_sample_cbd_portable, case_sample_cbd_simd, 0x0D),
}

const CASES: &[Case] = &[
    Case {
        name: "mlkem-kernel-ntt-portable",
        symbol: "case_ntt_portable",
        repetitions: REPETITIONS,
        run: case_ntt_portable,
    },
    Case {
        name: "mlkem-kernel-ntt-simd",
        symbol: "case_ntt_simd",
        repetitions: REPETITIONS,
        run: case_ntt_simd,
    },
    Case {
        name: "mlkem-kernel-inv-ntt-portable",
        symbol: "case_inv_ntt_portable",
        repetitions: REPETITIONS,
        run: case_inv_ntt_portable,
    },
    Case {
        name: "mlkem-kernel-inv-ntt-simd",
        symbol: "case_inv_ntt_simd",
        repetitions: REPETITIONS,
        run: case_inv_ntt_simd,
    },
    Case {
        name: "mlkem-kernel-base-mul-add-portable",
        symbol: "case_base_mul_add_portable",
        repetitions: REPETITIONS,
        run: case_base_mul_add_portable,
    },
    Case {
        name: "mlkem-kernel-base-mul-add-simd",
        symbol: "case_base_mul_add_simd",
        repetitions: REPETITIONS,
        run: case_base_mul_add_simd,
    },
    Case {
        name: "mlkem-kernel-reduce-portable",
        symbol: "case_reduce_portable",
        repetitions: REPETITIONS,
        run: case_reduce_portable,
    },
    Case {
        name: "mlkem-kernel-reduce-simd",
        symbol: "case_reduce_simd",
        repetitions: REPETITIONS,
        run: case_reduce_simd,
    },
    Case {
        name: "mlkem-kernel-add-assign-portable",
        symbol: "case_add_portable",
        repetitions: REPETITIONS,
        run: case_add_portable,
    },
    Case {
        name: "mlkem-kernel-add-assign-simd",
        symbol: "case_add_simd",
        repetitions: REPETITIONS,
        run: case_add_simd,
    },
    Case {
        name: "mlkem-kernel-sub-assign-portable",
        symbol: "case_sub_portable",
        repetitions: REPETITIONS,
        run: case_sub_portable,
    },
    Case {
        name: "mlkem-kernel-sub-assign-simd",
        symbol: "case_sub_simd",
        repetitions: REPETITIONS,
        run: case_sub_simd,
    },
    Case {
        name: "mlkem-kernel-sample-cbd-portable",
        symbol: "case_sample_cbd_portable",
        repetitions: REPETITIONS,
        run: case_sample_cbd_portable,
    },
    Case {
        name: "mlkem-kernel-sample-cbd-simd",
        symbol: "case_sample_cbd_simd",
        repetitions: REPETITIONS,
        run: case_sample_cbd_simd,
    },
];

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("mlkem_bench: {message}");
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
            println!("usage: mlkem_bench <wall|callgrind|gate|list|count> [case-name]");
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
            samples.push(start.elapsed().as_secs_f64() / f64::from(case.repetitions));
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
    println!("Wall-clock numbers are noisy and are not a side-channel claim.");
}

fn run_callgrind(cases: &[&Case]) -> Result<(), String> {
    require_valgrind()?;
    let executable = std::env::current_exe().map_err(|error| error.to_string())?;
    print_environment();
    println!("| case | Ir | Bc | Bi | Ir/op |");
    println!("| --- | ---: | ---: | ---: | ---: |");
    for case in cases {
        let (instructions, branches, indirect) = callgrind_counts(case, &executable)?;
        let operations = u64::from(case.repetitions);
        println!(
            "| `{}` | {instructions} | {branches} | {indirect} | {} |",
            case.name,
            instructions.checked_div(operations).unwrap_or(0)
        );
    }
    println!();
    println!("Callgrind counts cover the measured case body only. They are dynamic");
    println!("evidence for these inputs, not a proof.");
    Ok(())
}

fn require_valgrind() -> Result<(), String> {
    if Command::new("valgrind").arg("--version").output().is_err() {
        return Err(String::from("valgrind is required for callgrind mode"));
    }
    Ok(())
}

fn callgrind_counts(case: &Case, executable: &Path) -> Result<(u64, u64, u64), String> {
    let output_dir = Path::new("target/mlkem-callgrind");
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

/// Enforces `Ir` and `Bc` of every AVX2 case at or below its portable pair.
fn run_gate() -> Result<(), String> {
    require_valgrind()?;
    let executable = std::env::current_exe().map_err(|error| error.to_string())?;
    let mut failures = Vec::new();
    for portable in CASES.iter().filter(|case| case.name.ends_with("-portable")) {
        let base = portable.name.trim_end_matches("-portable");
        let simd_name = format!("{base}-simd");
        let Some(simd) = CASES.iter().find(|case| case.name == simd_name) else {
            failures.push(format!("missing accelerated case `{simd_name}`"));
            continue;
        };
        let (portable_ir, portable_bc, portable_bi) = callgrind_counts(portable, &executable)?;
        let (simd_ir, simd_bc, simd_bi) = callgrind_counts(simd, &executable)?;
        println!(
            "gate {base}: portable Ir {portable_ir} Bc {portable_bc} Bi {portable_bi} | \
             avx2 Ir {simd_ir} Bc {simd_bc} Bi {simd_bi}"
        );
        if simd_ir > portable_ir {
            failures.push(format!("{base}: Ir {simd_ir} > portable {portable_ir}"));
        }
        if simd_bc > portable_bc {
            failures.push(format!("{base}: Bc {simd_bc} > portable {portable_bc}"));
        }
    }
    if failures.is_empty() {
        println!("mlkem gate: passed (every AVX2 case has Ir and Bc at or below portable)");
        Ok(())
    } else {
        for failure in &failures {
            println!("mlkem gate: FAILED {failure}");
        }
        Err(String::from("mlkem gate failed"))
    }
}

fn print_environment() {
    let rustc = Command::new("rustc")
        .arg("--version")
        .output()
        .ok()
        .and_then(|output| String::from_utf8(output.stdout).ok())
        .map(|text| text.trim().to_owned())
        .unwrap_or_else(|| String::from("rustc unavailable"));
    println!("host: {} {}", std::env::consts::OS, std::env::consts::ARCH);
    println!("toolchain: {rustc}");
    println!();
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
    (
        sorted.first().copied().unwrap_or(0.0),
        sorted.last().copied().unwrap_or(0.0),
    )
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
