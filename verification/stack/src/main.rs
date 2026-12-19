//! Worst-case stack measurement for ML-KEM operations.
//!
//! The parent process bisects a child process's thread stack size. The child
//! runs one operation on a thread with exactly that stack. A stack overflow
//! aborts the child, which the parent observes as a failed exit status. The
//! reported bound includes the Rust thread runtime overhead and is rounded up
//! to a 4 KiB multiple; it is an operational upper bound, not an exact frame
//! size.

use std::env;
use std::process::{Command, ExitCode};
use std::thread;

use pqcore_mlkem::{MlKem512, MlKem768, MlKem1024};

const OPERATIONS: [&str; 9] = [
    "mlkem512-keygen",
    "mlkem512-encaps",
    "mlkem512-decaps",
    "mlkem768-keygen",
    "mlkem768-encaps",
    "mlkem768-decaps",
    "mlkem1024-keygen",
    "mlkem1024-encaps",
    "mlkem1024-decaps",
];

const MIN_STACK: usize = 8 * 1024;
const MAX_STACK: usize = 1024 * 1024;
const STEP: usize = 4 * 1024;
const STACK_BUDGET: usize = 64 * 1024;

fn run_operation(name: &str) -> bool {
    match name {
        "mlkem512-keygen" => MlKem512::keygen_derand(&[1_u8; 32], &[2_u8; 32]).is_ok(),
        "mlkem512-encaps" => match MlKem512::keygen_derand(&[1_u8; 32], &[2_u8; 32]) {
            Ok((pk, _)) => MlKem512::encaps_derand(&pk, &[3_u8; 32]).is_ok(),
            Err(_) => false,
        },
        "mlkem512-decaps" => match MlKem512::keygen_derand(&[1_u8; 32], &[2_u8; 32]) {
            Ok((pk, dk)) => match MlKem512::encaps_derand(&pk, &[3_u8; 32]) {
                Ok((ct, _)) => MlKem512::decaps(&dk, &ct).is_ok(),
                Err(_) => false,
            },
            Err(_) => false,
        },
        "mlkem768-keygen" => MlKem768::keygen_derand(&[4_u8; 32], &[5_u8; 32]).is_ok(),
        "mlkem768-encaps" => match MlKem768::keygen_derand(&[4_u8; 32], &[5_u8; 32]) {
            Ok((pk, _)) => MlKem768::encaps_derand(&pk, &[6_u8; 32]).is_ok(),
            Err(_) => false,
        },
        "mlkem768-decaps" => match MlKem768::keygen_derand(&[4_u8; 32], &[5_u8; 32]) {
            Ok((pk, dk)) => match MlKem768::encaps_derand(&pk, &[6_u8; 32]) {
                Ok((ct, _)) => MlKem768::decaps(&dk, &ct).is_ok(),
                Err(_) => false,
            },
            Err(_) => false,
        },
        "mlkem1024-keygen" => MlKem1024::keygen_derand(&[7_u8; 32], &[8_u8; 32]).is_ok(),
        "mlkem1024-encaps" => match MlKem1024::keygen_derand(&[7_u8; 32], &[8_u8; 32]) {
            Ok((pk, _)) => MlKem1024::encaps_derand(&pk, &[9_u8; 32]).is_ok(),
            Err(_) => false,
        },
        "mlkem1024-decaps" => match MlKem1024::keygen_derand(&[7_u8; 32], &[8_u8; 32]) {
            Ok((pk, dk)) => match MlKem1024::encaps_derand(&pk, &[9_u8; 32]) {
                Ok((ct, _)) => MlKem1024::decaps(&dk, &ct).is_ok(),
                Err(_) => false,
            },
            Err(_) => false,
        },
        _ => false,
    }
}

fn child(stack: usize, operation: &str) -> ExitCode {
    let name = operation.to_owned();
    let handle = thread::Builder::new()
        .stack_size(stack)
        .spawn(move || run_operation(&name));
    match handle {
        Ok(handle) => match handle.join() {
            Ok(true) => ExitCode::SUCCESS,
            _ => ExitCode::FAILURE,
        },
        Err(_) => ExitCode::FAILURE,
    }
}

fn fits(executable: &str, stack: usize, operation: &str) -> bool {
    Command::new(executable)
        .args(["--child", &stack.to_string(), operation])
        .status()
        .map(|status| status.success())
        .unwrap_or(false)
}

fn measure(executable: &str, operation: &str) -> Option<usize> {
    if !fits(executable, MAX_STACK, operation) {
        return None;
    }
    // Bisect in units of STEP so rounding can never stall the interval.
    let mut low = MIN_STACK / STEP;
    let mut high = MAX_STACK / STEP;
    while low < high {
        let middle = low + (high - low) / 2;
        if fits(executable, middle * STEP, operation) {
            high = middle;
        } else {
            low = middle + 1;
        }
    }
    Some(low * STEP)
}

fn parent() -> ExitCode {
    let executable = match env::current_exe() {
        Ok(path) => path,
        Err(_) => return ExitCode::FAILURE,
    };
    let executable = executable.to_string_lossy().into_owned();
    let mut ok = true;
    for operation in OPERATIONS {
        match measure(&executable, operation) {
            Some(stack) => {
                let verdict = if stack > STACK_BUDGET {
                    ok = false;
                    "EXCEEDS BUDGET"
                } else {
                    "within budget"
                };
                println!(
                    "stack: {operation:<20} <= {stack:>7} B (budget {STACK_BUDGET} B) {verdict}"
                );
            }
            None => {
                ok = false;
                println!("stack: {operation:<20} could not be measured within {MAX_STACK} B");
            }
        }
    }
    if ok { ExitCode::SUCCESS } else { ExitCode::FAILURE }
}

fn main() -> ExitCode {
    let mut args = env::args().skip(1);
    if let (Some(flag), Some(stack), Some(operation)) = (args.next(), args.next(), args.next()) {
        if flag == "--child" {
            if let Ok(stack) = stack.parse::<usize>() {
                return child(stack, &operation);
            }
            return ExitCode::FAILURE;
        }
    }
    parent()
}
