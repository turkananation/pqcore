//! Kani harnesses for volatile zeroization and constant-time equality.

use crate::{
    SecretBytes, zeroize_volatile, zeroize_volatile_u16, zeroize_volatile_u32, zeroize_volatile_u64,
};

// REQ: PQC-FIPS-010
#[kani::proof]
fn zeroize_volatile_clears_every_byte() {
    let mut bytes: [u8; 16] = kani::any();
    zeroize_volatile(&mut bytes);
    for byte in bytes.iter() {
        assert!(*byte == 0);
    }
}

// REQ: PQC-FIPS-010
#[kani::proof]
fn zeroize_volatile_clears_word_buffers() {
    let mut words16: [u16; 8] = kani::any();
    zeroize_volatile_u16(&mut words16);
    for word in words16.iter() {
        assert!(*word == 0);
    }
    let mut words32: [u32; 8] = kani::any();
    zeroize_volatile_u32(&mut words32);
    for word in words32.iter() {
        assert!(*word == 0);
    }
    let mut words64: [u64; 4] = kani::any();
    zeroize_volatile_u64(&mut words64);
    for word in words64.iter() {
        assert!(*word == 0);
    }
}

// REQ: PQC-CT-002
#[kani::proof]
fn secret_equality_agrees_with_contents() {
    let left: [u8; 8] = kani::any();
    let right: [u8; 8] = kani::any();
    let secret_left = SecretBytes::from_array(left);
    let secret_right = SecretBytes::from_array(right);
    assert_eq!(secret_left.ct_eq(&secret_right), left == right);
    assert!(secret_left.ct_eq(&secret_left));
}
