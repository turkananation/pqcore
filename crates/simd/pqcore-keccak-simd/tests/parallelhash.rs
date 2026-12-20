//! Differential tests for ParallelHash inner-block batching.
//!
//! Every checked-in SP 800-185 ParallelHash/ParallelHashXOF example and a
//! deterministic pseudo-random corpus are hashed twice: once through the
//! portable scalar sponge and once through [`SimdKeccakKernel`], whose
//! `permute_x4` drives the four interleaved inner states. The two outputs must
//! be bit-identical, and the corpus outputs must equal the published values.

use std::fs;
use std::path::Path;

use pqcore_hash::{KeccakKernel, ParallelHash, PortableKeccakKernel, SHAKE128_RATE, SHAKE256_RATE};
use pqcore_keccak_simd::SimdKeccakKernel;
use pqcore_types::error::{Error, Result};
use serde_json::Value;

const DETAIL_IO: u32 = 0x0601;
const DETAIL_JSON: u32 = 0x0602;
const DETAIL_SCHEMA: u32 = 0x0603;
const DETAIL_FIELD: u32 = 0x0604;
const DETAIL_DIFFERENTIAL: u32 = 0x0605;

fn xorshift(value: &mut u64) -> u64 {
    let mut state = *value;
    state ^= state.wrapping_shl(13);
    state ^= state.wrapping_shr(7);
    state ^= state.wrapping_shl(17);
    *value = state;
    state
}

fn message(length: usize, seed: u64) -> Vec<u8> {
    let mut state = seed;
    (0..length)
        .map(|_| u8::try_from(xorshift(&mut state) & 0xFF).unwrap_or(0))
        .collect()
}

fn digest<K: KeccakKernel>(
    kernel: K,
    rate: usize,
    block_size: usize,
    customization: &[u8],
    input: &[u8],
    out: &mut [u8],
    xof: bool,
) -> Result<()> {
    let mut hasher = ParallelHash::new_with_kernel(kernel, rate, block_size, customization)?;
    hasher.update(input)?;
    if xof {
        hasher.finalize_xof()?.squeeze(out)
    } else {
        hasher.finalize(out)
    }
}

fn compare(
    rate: usize,
    block_size: usize,
    customization: &[u8],
    input: &[u8],
    length: usize,
) -> Result<()> {
    for xof in [false, true] {
        let mut scalar = vec![0_u8; length];
        digest(
            PortableKeccakKernel::new(),
            rate,
            block_size,
            customization,
            input,
            &mut scalar,
            xof,
        )?;
        let mut accelerated = vec![0_u8; length];
        digest(
            SimdKeccakKernel::new(),
            rate,
            block_size,
            customization,
            input,
            &mut accelerated,
            xof,
        )?;
        if accelerated != scalar {
            return Err(Error::internal(DETAIL_DIFFERENTIAL));
        }
    }
    Ok(())
}

fn corpus() -> Result<Value> {
    let path =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../testdata/sp800185/examples.json");
    let text = fs::read_to_string(path).map_err(|_| Error::internal(DETAIL_IO))?;
    serde_json::from_str(&text).map_err(|_| Error::invalid_argument(DETAIL_JSON))
}

fn string<'a>(object: &'a serde_json::Map<String, Value>, key: &str) -> Result<&'a str> {
    object
        .get(key)
        .and_then(Value::as_str)
        .ok_or(Error::invalid_argument(DETAIL_FIELD))
}

fn integer(object: &serde_json::Map<String, Value>, key: &str) -> Result<usize> {
    let raw = object
        .get(key)
        .and_then(Value::as_u64)
        .ok_or(Error::invalid_argument(DETAIL_FIELD))?;
    usize::try_from(raw).map_err(|_| Error::internal(DETAIL_FIELD))
}

fn hex_bytes(text: &str) -> Result<Vec<u8>> {
    hex::decode(text).map_err(|_| Error::invalid_argument(DETAIL_FIELD))
}

// REQ: PQC-ALG-006
#[test]
fn corpus_parallelhash_examples_match_scalar_and_x4() -> Result<()> {
    let document = corpus()?;
    let root = document
        .as_object()
        .ok_or(Error::invalid_argument(DETAIL_SCHEMA))?;
    let samples = root
        .get("samples")
        .and_then(Value::as_array)
        .ok_or(Error::invalid_argument(DETAIL_SCHEMA))?;
    let mut checked = 0_usize;
    for sample in samples {
        let object = sample
            .as_object()
            .ok_or(Error::invalid_argument(DETAIL_SCHEMA))?;
        let function = string(object, "function")?;
        if !function.starts_with("ParallelHash") {
            continue;
        }
        let rate = match integer(object, "securityBits")? {
            128 => SHAKE128_RATE,
            256 => SHAKE256_RATE,
            _ => return Err(Error::invalid_argument(DETAIL_FIELD)),
        };
        let block_size = integer(object, "blockSize")?;
        let input = hex_bytes(string(object, "dataHex")?)?;
        let customization = string(object, "customization")?.as_bytes();
        let expected = hex_bytes(string(object, "outputHex")?)?;
        let xof = function.ends_with("XOF");
        let mut scalar = vec![0_u8; expected.len()];
        digest(
            PortableKeccakKernel::new(),
            rate,
            block_size,
            customization,
            &input,
            &mut scalar,
            xof,
        )?;
        let mut accelerated = vec![0_u8; expected.len()];
        digest(
            SimdKeccakKernel::new(),
            rate,
            block_size,
            customization,
            &input,
            &mut accelerated,
            xof,
        )?;
        if scalar != expected || accelerated != expected {
            return Err(Error::internal(DETAIL_DIFFERENTIAL));
        }
        checked = checked.wrapping_add(1);
    }
    assert_eq!(checked, 12);
    Ok(())
}

// REQ: PQC-ALG-006
#[test]
fn randomized_parallelhash_matches_scalar() -> Result<()> {
    let block_sizes = [
        1_usize, 2, 7, 8, 63, 64, 135, 136, 137, 167, 168, 169, 200, 273,
    ];
    let mut seed = 0xA5A5_5A5A_0123_4567_u64;
    for _ in 0..160 {
        let strength = if xorshift(&mut seed) & 1 == 0 {
            128
        } else {
            256
        };
        let rate = if strength == 128 {
            SHAKE128_RATE
        } else {
            SHAKE256_RATE
        };
        let selector = usize::try_from(xorshift(&mut seed).wrapping_rem(14)).unwrap_or(0);
        let block_size = block_sizes.get(selector).copied().unwrap_or(1);
        let block_count = usize::try_from(xorshift(&mut seed).wrapping_rem(13)).unwrap_or(0);
        let extra = usize::try_from(xorshift(&mut seed).wrapping_rem(3)).unwrap_or(0);
        let length = block_count.wrapping_mul(block_size).wrapping_add(extra);
        let input = message(length, xorshift(&mut seed));
        let output_length = if strength == 128 { 32 } else { 64 };
        compare(rate, block_size, b"random", &input, output_length)?;
    }
    Ok(())
}

// REQ: PQC-ALG-006
#[test]
fn block_boundaries_match_scalar() -> Result<()> {
    for rate in [SHAKE128_RATE, SHAKE256_RATE] {
        for block_size in [1_usize, 8, 136, 168, 300, 1024] {
            let lengths = [
                0,
                1,
                block_size.wrapping_sub(1),
                block_size,
                block_size.wrapping_add(1),
                block_size.wrapping_mul(4),
                block_size.wrapping_mul(4).wrapping_add(1),
            ];
            for length in lengths {
                let input = message(length, 0x0FED_CBA9_8765_4321);
                compare(rate, block_size, b"", &input, 48)?;
            }
        }
    }
    Ok(())
}
