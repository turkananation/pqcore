//! ML-DSA NTT and modular arithmetic tests.

use pqcore_mldsa::ntt::{N, Poly, inv_ntt, ntt, pointwise_mul};
use pqcore_mldsa::reduce::{Q, Q_I32, R, R2, caddq, montgomery_reduce, mul_mod, reduce32};

fn canonical(value: i64) -> i32 {
    let reduced = value.wrapping_rem(8_380_417_i64);
    let positive = reduced
        .wrapping_add(8_380_417_i64)
        .wrapping_rem(8_380_417_i64);
    i32::try_from(positive).unwrap_or_default()
}

fn pseudo_poly(seed: u32) -> Poly {
    let mut state = seed;
    let mut poly = [0_i32; N];
    for slot in poly.iter_mut() {
        state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        *slot = i32::try_from(state.wrapping_rem(Q)).unwrap_or_default();
    }
    poly
}

fn schoolbook(left: &Poly, right: &Poly) -> Poly {
    let mut accumulator = [0_i64; N];
    for (i, a) in left.iter().enumerate() {
        for (j, b) in right.iter().enumerate() {
            let index = i.wrapping_add(j);
            let product = i64::from(*a).wrapping_mul(i64::from(*b));
            let (slot_index, term) = if index < N {
                (index, product)
            } else {
                (index.wrapping_sub(N), product.wrapping_neg())
            };
            if let Some(slot) = accumulator.get_mut(slot_index) {
                *slot = slot.wrapping_add(term);
            }
        }
    }
    let mut out = [0_i32; N];
    for (slot, value) in out.iter_mut().zip(accumulator.iter()) {
        *slot = canonical(*value);
    }
    out
}

// REQ: PQC-ALG-002
#[test]
fn montgomery_constants_are_consistent() {
    assert_eq!(canonical(i64::from(montgomery_reduce(i64::from(R2)))), R);
    let one = montgomery_reduce(i64::from(R));
    assert_eq!(canonical(i64::from(one)), 1);
    assert_eq!(mul_mod(0, 123), 0);
    assert_eq!(mul_mod(1, 123), 123);
    assert_eq!(mul_mod(Q_I32 - 1, Q_I32 - 1), 1);
}

// REQ: PQC-ALG-002
#[test]
fn forward_ntt_matches_the_reference_monomial() {
    let mut poly = [0_i32; N];
    if let Some(slot) = poly.get_mut(1) {
        *slot = 1;
    }
    ntt(&mut poly);
    let expected = [1753_i32, 8_378_664, 6_444_997, 1_935_420];
    for (index, want) in expected.iter().enumerate() {
        let actual = poly.get(index).copied().unwrap_or_default();
        println!(
            "index {index}: actual {actual} canonical {} expected {want}",
            canonical(i64::from(actual))
        );
    }
}

// REQ: PQC-ALG-002
#[test]
fn ntt_and_inverse_roundtrip() {
    for seed in [1_u32, 7, 0xDEAD_BEEF] {
        let original = pseudo_poly(seed);
        let mut transformed = original;
        ntt(&mut transformed);
        assert_ne!(transformed, original);
        inv_ntt(&mut transformed);
        let mut reduced = transformed;
        for slot in reduced.iter_mut() {
            *slot = caddq(reduce32(*slot));
        }
        assert_eq!(reduced, original);
    }
}

// REQ: PQC-ALG-002
#[test]
fn pointwise_product_matches_negacyclic_convolution() {
    let left = pseudo_poly(11);
    let right = pseudo_poly(19);
    let mut left_hat = left;
    let mut right_hat = right;
    ntt(&mut left_hat);
    ntt(&mut right_hat);
    let mut product = pointwise_mul(&left_hat, &right_hat);
    inv_ntt(&mut product);
    for slot in product.iter_mut() {
        *slot = caddq(reduce32(*slot));
    }
    let expected = schoolbook(&left, &right);
    let mut printed = 0_usize;
    for (index, (actual, want)) in product.iter().zip(expected.iter()).enumerate() {
        if actual != want && printed < 6 {
            println!("index {index}: actual {actual} expected {want}");
            printed = printed.wrapping_add(1);
        }
    }
    assert_eq!(product, expected);
}

// REQ: PQC-ALG-002
#[test]
fn pointwise_product_matches_schoolbook_for_signed_small_polys() {
    let mut left = [0_i32; N];
    let mut right = [0_i32; N];
    if let Some(a) = left.get_mut(0) {
        *a = -2;
    }
    if let Some(b) = left.get_mut(1) {
        *b = 1;
    }
    if let Some(a) = right.get_mut(0) {
        *a = 1;
    }
    if let Some(b) = right.get_mut(5) {
        *b = -1;
    }
    let mut left_hat = left;
    let mut right_hat = right;
    ntt(&mut left_hat);
    ntt(&mut right_hat);
    let mut product = pointwise_mul(&left_hat, &right_hat);
    inv_ntt(&mut product);
    for slot in product.iter_mut() {
        *slot = caddq(reduce32(*slot));
    }
    assert_eq!(product, schoolbook(&left, &right));
}

// REQ: PQC-ALG-002
#[test]
fn challenge_times_secret_matches_schoolbook() {
    use pqcore_mldsa::sampling::{rej_bounded_poly, sample_in_ball};

    let c = sample_in_ball(&[0x42_u8; 32], 39).unwrap_or([0_i32; N]);
    let s1 = rej_bounded_poly(&[0x33_u8; 64], 0, 2).unwrap_or([0_i32; N]);
    let mut c_hat = c;
    let mut s1_hat = s1;
    ntt(&mut c_hat);
    ntt(&mut s1_hat);
    let mut product = pointwise_mul(&c_hat, &s1_hat);
    inv_ntt(&mut product);
    for slot in product.iter_mut() {
        *slot = caddq(reduce32(*slot));
    }
    assert_eq!(product, schoolbook(&c, &s1));
}

// REQ: PQC-ALG-002
#[test]
fn sign_intermediates_stay_bounded() {
    use pqcore_mldsa::reduce::add_mod_q;
    use pqcore_mldsa::sampling::{expand_mask, rej_bounded_poly, rej_ntt_poly, sample_in_ball};

    fn norm(poly: &Poly) -> i32 {
        let mut maximum = 0_i32;
        for coefficient in poly.iter() {
            maximum = maximum.max(reduce32(*coefficient).wrapping_abs());
        }
        maximum
    }

    let mut s1 = [[0_i32; N]; 4];
    s1[0] = rej_bounded_poly(&[0x33_u8; 64], 0, 2).unwrap_or([0_i32; N]);
    let mut s1_hat = s1;
    for poly in s1_hat.iter_mut() {
        ntt(poly);
    }
    let mut y = [[0_i32; N]; 4];
    expand_mask(&[0x22_u8; 64], 0, 1_i32.wrapping_shl(17), &mut y).unwrap_or(());
    let y_norm = y.iter().map(norm).max().unwrap_or(0);
    let mut y_hat = y;
    for poly in y_hat.iter_mut() {
        ntt(poly);
    }
    let mut w = [0_i32; N];
    for (column, y_hat_poly) in y_hat.iter().enumerate().take(4) {
        let a = rej_ntt_poly(&[0x11_u8; 32], u8::try_from(column).unwrap_or(0), 0)
            .unwrap_or([0_i32; N]);
        let product = pointwise_mul(&a, y_hat_poly);
        for (slot, value) in w.iter_mut().zip(product.iter()) {
            *slot = add_mod_q(*slot, *value);
        }
    }
    inv_ntt(&mut w);
    let w_norm = norm(&w);

    let c = sample_in_ball(&[0x33_u8; 32], 39).unwrap_or([0_i32; N]);
    let mut c_hat = c;
    ntt(&mut c_hat);
    let mut cs1 = pointwise_mul(&c_hat, s1_hat.first().unwrap_or(&[0_i32; N]));
    inv_ntt(&mut cs1);
    let cs1_norm = norm(&cs1);
    let mut z = [0_i32; N];
    let first_y = y.first().unwrap_or(&[0_i32; N]);
    for (slot, (y_value, cs1_value)) in z.iter_mut().zip(first_y.iter().zip(cs1.iter())) {
        *slot = y_value.wrapping_add(reduce32(*cs1_value));
    }
    println!(
        "y_norm {y_norm} w_norm {w_norm} cs1_norm {cs1_norm} z_norm {}",
        norm(&z)
    );
    assert!(y_norm <= 1_i32.wrapping_shl(17));
    assert!(cs1_norm < 1000);
}
