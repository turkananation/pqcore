//! ML-DSA rounding and hint tests.

use pqcore_mldsa::rounding::{
    D, GAMMA2_32, GAMMA2_88, decompose, high_bits, low_bits, make_hint, power2round, use_hint,
};

fn canonical(value: i32) -> i32 {
    let reduced = value.wrapping_rem(8_380_417);
    if reduced < 0 {
        reduced.wrapping_add(8_380_417)
    } else {
        reduced
    }
}

// REQ: PQC-ALG-002
#[test]
fn power2round_splits_with_a_centered_remainder() {
    let step = 1_i32.wrapping_shl(D);
    let half = 1_i32.wrapping_shl(D.wrapping_sub(1));
    for value in [
        -8_000_000_i32,
        -4097,
        -4096,
        -1,
        0,
        1,
        4095,
        4096,
        8_000_000,
    ] {
        let (high, low) = power2round(value);
        assert_eq!(high.wrapping_mul(step).wrapping_add(low), value);
        assert!(low.wrapping_neg() <= half);
        assert!(low <= half);
    }
}

// REQ: PQC-ALG-002
#[test]
fn decompose_reconstructs_modulo_q() {
    for gamma2 in [GAMMA2_32, GAMMA2_88] {
        for value in [-8_380_416_i32, -100_000, -1, 0, 1, 100_000, 8_380_416] {
            let (high, low) = decompose(value, gamma2);
            assert_eq!(high_bits(value, gamma2), high);
            assert_eq!(low_bits(value, gamma2), low);
            assert!(low.wrapping_neg() <= gamma2);
            assert!(low <= gamma2);
            let rebuilt = low.wrapping_add(high.wrapping_mul(gamma2.wrapping_mul(2)));
            assert_eq!(canonical(rebuilt), canonical(value));
        }
    }
}

// REQ: PQC-ALG-002
#[test]
fn hints_are_binary_and_zero_hint_is_identity() {
    for gamma2 in [GAMMA2_32, GAMMA2_88] {
        for value in [-500_000_i32, -95_232, -1, 0, 1, 95_232, 500_000] {
            let (high, low) = decompose(value, gamma2);
            let hint = make_hint(low, high, gamma2);
            assert!(hint <= 1);
            assert_eq!(use_hint(0, value, gamma2), high);
        }
    }
}
