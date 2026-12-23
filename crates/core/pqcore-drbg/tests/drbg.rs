//! HMAC_DRBG known-answer and state tests.

use pqcore_drbg::{EntropySource, HmacDrbg, MAX_REQUEST_BYTES};
use pqcore_types::Result;
use pqcore_types::traits::Rbg;

fn nibble(byte: u8) -> u8 {
    match byte {
        b'0'..=b'9' => byte.wrapping_sub(b'0'),
        b'a'..=b'f' => byte.wrapping_sub(b'a').wrapping_add(10),
        b'A'..=b'F' => byte.wrapping_sub(b'A').wrapping_add(10),
        _ => 0,
    }
}

fn hex<const N: usize>(text: &str) -> [u8; N] {
    let mut out = [0_u8; N];
    for (slot, pair) in out.iter_mut().zip(text.as_bytes().chunks(2)) {
        if let [high, low] = pair {
            *slot = nibble(*high).wrapping_shl(4) | nibble(*low);
        }
    }
    out
}

fn entropy() -> [u8; 32] {
    let mut out = [0_u8; 32];
    for (index, slot) in out.iter_mut().enumerate() {
        *slot = u8::try_from(index).unwrap_or_default();
    }
    out
}

fn nonce() -> [u8; 16] {
    let mut out = [0_u8; 16];
    for (index, slot) in out.iter_mut().enumerate() {
        *slot = u8::try_from(index.wrapping_add(32)).unwrap_or_default();
    }
    out
}

// REQ: PQC-FIPS-009
#[test]
fn matches_a_cross_checked_kat() -> Result<()> {
    let mut drbg = HmacDrbg::new();
    drbg.instantiate(&entropy(), &nonce(), &[])?;
    let mut output = [0_u8; 64];
    drbg.generate(&mut output, &[])?;
    assert_eq!(
        output,
        hex::<64>(
            "0ffb80875a3e9022a4941a3fa1b0d3611df14e1cf651a73ce9229b9f3ad56887\
             680428845710288ea4391ca6f21df8cd88b7b27a8dfc16559540739759480c16"
        )
    );
    Ok(())
}

// REQ: PQC-FIPS-009
#[test]
fn reseed_and_additional_input_change_the_stream() -> Result<()> {
    let mut first = HmacDrbg::new();
    first.instantiate(&entropy(), &nonce(), &[])?;
    let mut second = HmacDrbg::new();
    second.instantiate(&entropy(), &nonce(), &[])?;

    let mut with_additional = [0_u8; 32];
    first.generate(&mut with_additional, b"additional")?;
    let mut without_additional = [0_u8; 32];
    second.generate(&mut without_additional, &[])?;
    assert_ne!(with_additional, without_additional);

    let mut reseeded = [0_u8; 32];
    second.reseed(&entropy(), b"reseed")?;
    second.generate(&mut reseeded, &[])?;
    assert_ne!(reseeded, without_additional);
    Ok(())
}

// REQ: PQC-FIPS-009
#[test]
fn requests_are_bounded_and_split_across_blocks() -> Result<()> {
    let mut drbg = HmacDrbg::new();
    drbg.instantiate(&entropy(), &nonce(), &[])?;
    let mut output = [0_u8; 100];
    drbg.generate(&mut output, &[])?;
    assert!(output.iter().any(|byte| *byte != 0));

    assert!(drbg.generate(&mut [], &[]).is_err());
    let mut oversized = [0_u8; MAX_REQUEST_BYTES.wrapping_add(1)];
    assert!(drbg.generate(&mut oversized, &[]).is_err());
    Ok(())
}

// REQ: PQC-FIPS-010
#[test]
fn failed_generate_scrubs_the_output_slice() -> Result<()> {
    let mut drbg = HmacDrbg::new();
    drbg.instantiate(&entropy(), &nonce(), &[])?;
    let mut empty = [];
    assert!(drbg.generate(&mut empty, &[]).is_err());

    let mut oversized = vec![0xA5_u8; MAX_REQUEST_BYTES.wrapping_add(1)];
    assert!(drbg.generate(&mut oversized, &[]).is_err());
    assert!(oversized.iter().all(|byte| *byte == 0));

    let mut uninitialized = HmacDrbg::new();
    let mut output = [0x5A_u8; 32];
    assert!(uninitialized.generate(&mut output, &[]).is_err());
    assert!(output.iter().all(|byte| *byte == 0));
    Ok(())
}

// REQ: PQC-FIPS-009
#[test]
fn entropy_and_nonce_lengths_are_enforced() {
    let mut drbg = HmacDrbg::new();
    assert!(drbg.instantiate(&[0_u8; 31], &nonce(), &[]).is_err());
    assert!(drbg.instantiate(&entropy(), &[0_u8; 15], &[]).is_err());
    let oversized = [0_u8; 200];
    assert!(drbg.instantiate(&entropy(), &nonce(), &oversized).is_err());
}

// REQ: PQC-FIPS-009
#[test]
fn zeroize_requires_reinstantiation() -> Result<()> {
    let mut drbg = HmacDrbg::new();
    let mut output = [0_u8; 32];
    assert!(drbg.generate(&mut output, &[]).is_err());
    drbg.instantiate(&entropy(), &nonce(), &[])?;
    drbg.generate(&mut output, &[])?;
    drbg.zeroize();
    assert!(drbg.generate(&mut output, &[]).is_err());
    drbg.instantiate(&entropy(), &nonce(), &[])?;
    assert!(drbg.fill(&mut output).is_ok());
    Ok(())
}

// REQ: PQC-FIPS-009
#[test]
fn process_change_fails_closed() -> Result<()> {
    use std::sync::atomic::{AtomicU64, Ordering};

    static PROCESS: AtomicU64 = AtomicU64::new(1);
    fn probe() -> u64 {
        PROCESS.load(Ordering::SeqCst)
    }

    let mut drbg = HmacDrbg::new();
    drbg.set_process_probe(probe);
    drbg.instantiate(&entropy(), &nonce(), &[])?;
    let mut output = [0_u8; 32];
    drbg.generate(&mut output, &[])?;

    // A forked child shares the state but not the identity: fail closed.
    PROCESS.store(2, Ordering::SeqCst);
    let mut after = [0x5A_u8; 32];
    assert!(drbg.generate(&mut after, &[]).is_err());
    assert!(after.iter().all(|byte| *byte == 0));
    assert!(drbg.reseed(&entropy(), &[]).is_err());
    PROCESS.store(1, Ordering::SeqCst);
    Ok(())
}

struct FixedEntropy {
    byte: u8,
}
impl EntropySource for FixedEntropy {
    fn fill(&mut self, out: &mut [u8]) -> Result<()> {
        out.fill(self.byte);
        Ok(())
    }
}

// REQ: PQC-FIPS-009
#[test]
fn platform_entropy_source_can_drive_instantiation() -> Result<()> {
    let mut source = FixedEntropy { byte: 0xA5 };
    let mut seed = [0_u8; 32];
    source.fill(&mut seed)?;
    assert!(seed.iter().all(|byte| *byte == 0xA5));
    let mut drbg = HmacDrbg::new();
    drbg.instantiate(&seed, &nonce(), &[])?;
    let mut output = [0_u8; 32];
    drbg.generate(&mut output, &[])?;
    assert!(output.iter().any(|byte| *byte != 0));
    Ok(())
}
