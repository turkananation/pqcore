//! Secret container and volatile zeroization tests.

use pqcore_secret::{SecretBytes, zeroize_volatile};

// REQ: PQC-FIPS-010
#[test]
fn debug_is_redacted() {
    let secret = SecretBytes::from_array([0xAB_u8; 8]);
    let rendered = format!("{secret:?}");
    assert!(rendered.contains("REDACTED"));
    assert!(!rendered.contains("AB"));
}

// REQ: PQC-FIPS-010
#[test]
fn equality_is_constant_time_but_semantically_exact() {
    let first = SecretBytes::from_array([1_u8, 2, 3]);
    let same = SecretBytes::from_array([1_u8, 2, 3]);
    let different = SecretBytes::from_array([1_u8, 2, 4]);
    assert!(first.ct_eq(&same));
    assert!(!first.ct_eq(&different));
}

// REQ: PQC-FIPS-010
#[test]
fn zeroize_clears_every_byte() {
    let mut secret = SecretBytes::from_array([0x5A_u8; 16]);
    secret.zeroize();
    assert!(secret.as_secret_slice().iter().all(|byte| *byte == 0));

    let mut buffer = [0xFF_u8; 32];
    zeroize_volatile(&mut buffer);
    assert!(buffer.iter().all(|byte| *byte == 0));

    let mut words16 = [0xFFFF_u16; 8];
    pqcore_secret::zeroize_volatile_u16(&mut words16);
    assert!(words16.iter().all(|word| *word == 0));
    let mut words32 = [0xFFFF_FFFF_u32; 8];
    pqcore_secret::zeroize_volatile_u32(&mut words32);
    assert!(words32.iter().all(|word| *word == 0));
    let mut words64 = [0xFFFF_FFFF_FFFF_FFFF_u64; 8];
    pqcore_secret::zeroize_volatile_u64(&mut words64);
    assert!(words64.iter().all(|word| *word == 0));
    let mut words_i32 = [-1_i32; 8];
    pqcore_secret::zeroize_volatile_i32(&mut words_i32);
    assert!(words_i32.iter().all(|word| *word == 0));

    #[derive(Clone, Copy, PartialEq, Eq)]
    struct Wrapper(u64);
    let mut wrapped = [Wrapper(0xAAAA_BBBB_CCCC_DDDD); 4];
    pqcore_secret::zeroize_volatile_copy(&mut wrapped, Wrapper(0));
    assert!(wrapped.iter().all(|value| *value == Wrapper(0)));
}

// REQ: PQC-FIPS-010
#[test]
fn mutable_secret_slice_is_cleared_by_zeroize() {
    let mut secret = SecretBytes::from_array([0x33_u8; 8]);
    secret.as_mut_secret_slice().fill(0x77);
    secret.zeroize();
    assert!(secret.as_secret_slice().iter().all(|byte| *byte == 0));
}
