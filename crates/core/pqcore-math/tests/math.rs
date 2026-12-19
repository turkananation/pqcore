//! Unit tests for the math layer.

use pqcore_math::modular::{Barrett, Montgomery, add_mod, mul_mod, pow_mod, sub_mod};
use pqcore_math::ntt::{NttParams, intt, ntt};
use pqcore_math::poly::{add_assign, negate, pointwise_mul, sub_assign};

const Q: u32 = 3329;

fn reference_add(left: u32, right: u32) -> u32 {
    u32::try_from(
        u64::from(left)
            .wrapping_add(u64::from(right))
            .checked_rem(u64::from(Q))
            .unwrap_or_default(),
    )
    .unwrap_or_default()
}

// REQ: PQC-VER-001
#[test]
fn modular_operations_match_reference_on_samples() {
    let samples = [0_u32, 1, 2, 1664, 3328];
    for left in samples {
        for right in samples {
            assert_eq!(add_mod(left, right, Q), Ok(reference_add(left, right)));
            let difference = if left >= right {
                left.wrapping_sub(right)
            } else {
                Q.wrapping_sub(right).wrapping_add(left)
            };
            assert_eq!(sub_mod(left, right, Q), Ok(difference));
            let product = u32::try_from(
                u64::from(left)
                    .wrapping_mul(u64::from(right))
                    .checked_rem(u64::from(Q))
                    .unwrap_or_default(),
            )
            .unwrap_or_default();
            assert_eq!(mul_mod(left, right, Q), Ok(product));
        }
    }
}

// REQ: PQC-VER-001
#[test]
fn modular_operations_reject_invalid_inputs() {
    assert!(add_mod(0, 0, 0).is_err());
    assert!(add_mod(Q, 0, Q).is_err());
    assert!(sub_mod(0, Q, Q).is_err());
    assert!(mul_mod(0, Q, Q).is_err());
    assert!(pow_mod(Q, 1, Q).is_err());
}

// REQ: PQC-VER-001
#[test]
fn pow_mod_matches_repeated_multiplication() {
    assert_eq!(pow_mod(3, 0, 17), Ok(1));
    assert_eq!(pow_mod(3, 4, 17), Ok(13));
    assert_eq!(pow_mod(9, 8, 17), Ok(1));
    assert_eq!(pow_mod(9, 4, 17), Ok(16));
}

// REQ: PQC-VER-001
#[test]
fn barrett_matches_modulo_on_bounded_values() {
    let barrett = Barrett::new(Q);
    assert!(barrett.is_ok());
    if let Ok(barrett) = barrett {
        for high in [0_u64, 1, 2, 100, 3328] {
            for low in [0_u64, 1, 17, 1664, 3328] {
                let value = high.wrapping_mul(u64::from(Q)).wrapping_add(low);
                if value < u64::from(Q).wrapping_mul(u64::from(Q)) {
                    assert_eq!(
                        barrett.reduce(value),
                        Ok(u32::try_from(value.wrapping_rem(u64::from(Q))).unwrap_or_default())
                    );
                }
            }
        }
        assert!(
            barrett
                .reduce(u64::from(Q).wrapping_mul(u64::from(Q)))
                .is_err()
        );
    }
}

// REQ: PQC-VER-001
#[test]
fn montgomery_roundtrips_multiplication() {
    let montgomery = Montgomery::new(Q);
    assert!(montgomery.is_ok());
    if let Ok(montgomery) = montgomery {
        for left in [0_u32, 1, 2, 1664, 3328] {
            for right in [0_u32, 1, 3, 1664, 3328] {
                let left_m = montgomery.to_montgomery(left);
                let right_m = montgomery.to_montgomery(right);
                assert!(left_m.is_ok() && right_m.is_ok());
                if let (Ok(left_m), Ok(right_m)) = (left_m, right_m) {
                    let product = montgomery.mul(left_m, right_m);
                    assert!(product.is_ok());
                    if let Ok(product) = product {
                        assert_eq!(
                            montgomery.to_standard(product),
                            Ok(u32::try_from(
                                u64::from(left)
                                    .wrapping_mul(u64::from(right))
                                    .checked_rem(u64::from(Q))
                                    .unwrap_or_default()
                            )
                            .unwrap_or_default())
                        );
                    }
                }
            }
        }
    }
    assert!(Montgomery::new(4).is_err());
    assert!(Montgomery::new(1).is_err());
}

struct ToyParams;

impl NttParams for ToyParams {
    const N: usize = 8;
    const MODULUS: u32 = 17;
    const ROOT: u32 = 2;
}

// REQ: PQC-VER-001
#[test]
fn ntt_roundtrips() -> pqcore_types::Result<()> {
    let mut values = [0_u32; 8];
    for (index, slot) in values.iter_mut().enumerate() {
        *slot = u32::try_from(index.wrapping_rem(17)).unwrap_or_default();
    }
    let original = values;
    ntt::<ToyParams>(&mut values)?;
    assert_ne!(values, original);
    intt::<ToyParams>(&mut values)?;
    assert_eq!(values, original);
    Ok(())
}

// REQ: PQC-VER-001
#[test]
fn ntt_rejects_invalid_lengths_and_values() {
    let mut short = [0_u32; 4];
    assert!(ntt::<ToyParams>(&mut short).is_err());
    let mut unreduced = [17_u32; 8];
    assert!(ntt::<ToyParams>(&mut unreduced).is_err());
    let mut empty = [0_u32; 0];
    assert!(intt::<ToyParams>(&mut empty).is_err());
}

// REQ: PQC-VER-001
#[test]
fn polynomial_operations_validate_and_compute() -> pqcore_types::Result<()> {
    let mut left = [1_u32, 2, 3];
    let right = [4_u32, 5, 6];
    add_assign(&mut left, &right, Q)?;
    assert_eq!(left, [5, 7, 9]);
    sub_assign(&mut left, &right, Q)?;
    assert_eq!(left, [1, 2, 3]);
    pointwise_mul(&mut left, &right, Q)?;
    assert_eq!(left, [4, 10, 18]);
    negate(&mut left, Q)?;
    assert_eq!(
        left,
        [Q.wrapping_sub(4), Q.wrapping_sub(10), Q.wrapping_sub(18)]
    );

    assert!(add_assign(&mut [0_u32; 2], &[0_u32; 3], Q).is_err());
    assert!(pointwise_mul(&mut [Q], &[1], Q).is_err());
    assert!(negate(&mut [Q], Q).is_err());
    Ok(())
}
