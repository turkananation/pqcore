#!/usr/bin/env cargo
//! Generates bit-exact kernel vectors from the Rust model.

use std::fs;
use std::path::PathBuf;

use pqcore_hash::keccak_f1600;
use pqcore_math::{NttParams, intt, ntt};

struct ToyParams;

impl NttParams for ToyParams {
    const N: usize = 8;
    const MODULUS: u32 = 17;
    const ROOT: u32 = 2;
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../..");
    let golden = root.join("hw/golden");
    fs::create_dir_all(&golden)?;

    let mut state = [0_u64; 25];
    for (index, lane) in state.iter_mut().enumerate() {
        *lane = u64::try_from(index)
            .unwrap_or_default()
            .wrapping_mul(0x9E37_79B9_7F4A_7C15)
            ^ 0x0123_4567_89AB_CDEF;
    }
    let input = state;
    keccak_f1600(&mut state);
    let mut keccak = String::new();
    keccak.push_str("# kernel: keccak_f1600\n# words: 25 x u64\n");
    keccak.push_str(&format!("# input: {}\n", encode64(&input)));
    keccak.push_str(&format!("# output: {}\n", encode64(&state)));
    fs::write(golden.join("keccak_f1600.txt"), keccak)?;

    let mut coefficients = [0_u32; ToyParams::N];
    for (index, coefficient) in coefficients.iter_mut().enumerate() {
        *coefficient = u32::try_from(index.wrapping_rem(17)).unwrap_or_default();
    }
    let input = coefficients;
    ntt::<ToyParams>(&mut coefficients)?;
    let transformed = coefficients;
    intt::<ToyParams>(&mut coefficients)?;
    if coefficients != input {
        return Err("NTT roundtrip failed".into());
    }
    let mut ntt_text = String::new();
    ntt_text.push_str("# kernel: ntt_toy_n8_q17_root9\n# words: 8 x u32\n");
    ntt_text.push_str(&format!("# input: {}\n", encode32(&input)));
    ntt_text.push_str(&format!("# forward: {}\n", encode32(&transformed)));
    ntt_text.push_str(&format!("# inverse: {}\n", encode32(&coefficients)));
    fs::write(golden.join("ntt_toy.txt"), ntt_text)?;

    println!("golden vectors written to {}", golden.display());
    Ok(())
}

fn encode64(words: &[u64]) -> String {
    words
        .iter()
        .map(|word| format!("{word:016x}"))
        .collect::<Vec<String>>()
        .join(" ")
}

fn encode32(words: &[u32]) -> String {
    words
        .iter()
        .map(|word| format!("{word:08x}"))
        .collect::<Vec<String>>()
        .join(" ")
}
