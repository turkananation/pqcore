//! Bit-oriented FIPS 202 sponge tests.

use pqcore_hash::{BitSponge, SHA3_224_RATE, SHA3_256_RATE, Sha3_256};
use pqcore_types::Result;

fn bits_to_bytes(bits: &str) -> Vec<u8> {
    let mut out = vec![0_u8; bits.len().div_ceil(8)];
    for (index, bit) in bits.bytes().enumerate() {
        if bit == b'1'
            && let Some(slot) = out.get_mut(index / 8)
        {
            *slot |= 1 << (index % 8);
        }
    }
    out
}

fn hex_bytes(text: &str) -> Vec<u8> {
    text.as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .filter_map(|pair| core::str::from_utf8(pair).ok())
        .filter_map(|pair| u8::from_str_radix(pair, 16).ok())
        .collect()
}

// REQ: PQC-ALG-006
#[test]
fn nist_sha3_224_five_bit_example_matches() -> Result<()> {
    let message = bits_to_bytes("11001");
    let mut sponge = BitSponge::new(SHA3_224_RATE, 0x06, 3)?;
    sponge.absorb_bits(&message, 5)?;
    sponge.finalize()?;
    let mut output = [0_u8; 28];
    sponge.squeeze_bits(&mut output, 224)?;
    assert_eq!(
        output.as_slice(),
        hex_bytes("ffbad5da96bad71789330206dc6768ecaeb1b32dca6b3301489674ab").as_slice()
    );
    Ok(())
}

// REQ: PQC-ALG-006
#[test]
fn byte_aligned_bits_match_the_byte_sponge() -> Result<()> {
    let message = [0x11_u8, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99];
    let mut reference = Sha3_256::new()?;
    reference.update(&message)?;
    let expected = reference.digest()?;

    let mut sponge = BitSponge::new(SHA3_256_RATE, 0x06, 3)?;
    sponge.absorb_bits(&message, message.len() * 8)?;
    sponge.finalize()?;
    let mut output = [0_u8; 32];
    sponge.squeeze_bits(&mut output, 256)?;
    assert_eq!(output, expected);
    Ok(())
}

// REQ: PQC-ALG-006
#[test]
fn partial_byte_absorbs_concatenate() -> Result<()> {
    let first = bits_to_bytes("101");
    let second = bits_to_bytes("10110");

    let mut split = BitSponge::new(SHA3_256_RATE, 0x06, 3)?;
    split.absorb_bits(&first, 3)?;
    split.absorb_bits(&second, 5)?;
    split.finalize()?;
    let mut split_out = [0_u8; 8];
    split.squeeze_bits(&mut split_out, 64)?;

    let combined = bits_to_bytes("10110110");
    let mut whole = BitSponge::new(SHA3_256_RATE, 0x06, 3)?;
    whole.absorb_bits(&combined, 8)?;
    whole.finalize()?;
    let mut whole_out = [0_u8; 8];
    whole.squeeze_bits(&mut whole_out, 64)?;
    assert_eq!(split_out, whole_out);
    Ok(())
}

// REQ: PQC-ALG-006
#[test]
fn incremental_squeeze_concatenates() -> Result<()> {
    let message = [0x5A_u8; 7];
    let mut one_shot = BitSponge::new(SHA3_256_RATE, 0x1F, 5)?;
    one_shot.absorb_bits(&message, 56)?;
    one_shot.finalize()?;
    let mut expected = [0_u8; 40];
    one_shot.squeeze_bits(&mut expected, 320)?;

    let mut incremental = BitSponge::new(SHA3_256_RATE, 0x1F, 5)?;
    incremental.absorb_bits(&message, 56)?;
    incremental.finalize()?;
    let mut first = [0_u8; 16];
    let mut second = [0_u8; 24];
    incremental.squeeze_bits(&mut first, 128)?;
    incremental.squeeze_bits(&mut second, 192)?;
    let mut combined = [0_u8; 40];
    combined[..16].copy_from_slice(&first);
    combined[16..].copy_from_slice(&second);
    assert_eq!(combined, expected);
    Ok(())
}

// REQ: PQC-ALG-006
#[test]
fn invalid_states_and_lengths_are_rejected() -> Result<()> {
    assert!(BitSponge::new(0, 0x06, 3).is_err());
    assert!(BitSponge::new(7, 0x06, 3).is_err());
    assert!(BitSponge::new(SHA3_256_RATE, 0x06, 0).is_err());
    assert!(BitSponge::new(SHA3_256_RATE, 0x06, 9).is_err());

    let mut sponge = BitSponge::new(SHA3_256_RATE, 0x06, 3)?;
    let mut out = [0_u8; 4];
    assert!(sponge.squeeze_bits(&mut out, 8).is_err());
    assert!(sponge.absorb_bits(&[0_u8; 1], 9).is_err());
    sponge.absorb_bits(&[0_u8; 1], 8)?;
    sponge.finalize()?;
    assert!(sponge.finalize().is_err());
    assert!(sponge.absorb_bits(&[0_u8; 1], 1).is_err());
    assert!(sponge.squeeze_bits(&mut out, 33).is_err());
    sponge.squeeze_bits(&mut out, 32)?;
    Ok(())
}
