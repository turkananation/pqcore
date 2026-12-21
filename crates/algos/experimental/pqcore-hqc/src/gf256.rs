//! Constant-time arithmetic in GF(2^8).
//!
//! The field is `F_2[X] / (X^8 + X^4 + X^3 + X + 1)` as fixed by HQC
//! specification v5.1. Multiplication is a fixed eight-step shift-and-xor
//! loop; no table is indexed by a secret value and no branch depends on an
//! operand.

/// Primitive element `alpha = 0x03` of the field.
pub(crate) const ALPHA: u8 = 0x03;

/// Multiplicative group order (`2^8 - 1`).
pub(crate) const ORDER: u32 = 255;

/// Low byte of the field polynomial `x^8 + x^4 + x^3 + x + 1`.
const REDUCTION: u8 = 0x1B;

/// Multiplies two field elements.
pub(crate) fn mul(left: u8, right: u8) -> u8 {
    let mut a = left;
    let mut b = right;
    let mut product = 0_u8;
    for _ in 0..8 {
        // The barrier stops LLVM from turning the unrolled mask select into a
        // bit-test branch chain on the secret operand.
        let mask = pqcore_ct::optimization_barrier(0_u8.wrapping_sub(b & 1));
        product ^= a & mask;
        let high = a >> 7;
        a = a.wrapping_shl(1) ^ (REDUCTION & 0_u8.wrapping_sub(high));
        b >>= 1;
    }
    product
}

/// Squares a field element.
pub(crate) fn square(value: u8) -> u8 {
    mul(value, value)
}

/// Inverts a field element; `inverse(0)` is `0`.
///
/// Uses the fixed addition chain
/// `1 2 3 4 7 11 15 30 60 120 127 254`, so the sequence of operations does
/// not depend on the value.
pub(crate) fn inverse(value: u8) -> u8 {
    let a2 = square(value); // a^2
    let a3 = mul(a2, value); // a^3
    let a4 = square(a2); // a^4
    let a7 = mul(a4, a3); // a^7
    let a11 = mul(a4, a7); // a^11
    let a15 = mul(a11, a4); // a^15
    let a30 = square(a15);
    let a60 = square(a30);
    let a120 = square(a60);
    let a127 = mul(a120, a7);
    square(a127) // a^254
}

/// Returns `alpha^exponent` for a public exponent.
pub(crate) fn alpha_pow(exponent: u32) -> u8 {
    let mut result = 1_u8;
    let mut base = ALPHA;
    let mut remaining = exponent % ORDER;
    for _ in 0..8 {
        let mask = 0_u8.wrapping_sub(u8::from((remaining & 1) == 1));
        let product = mul(result, base);
        result = (result & !mask) | (product & mask);
        base = square(base);
        remaining >>= 1;
    }
    result
}

#[cfg(test)]
mod tests {
    use super::{ALPHA, ORDER, alpha_pow, inverse, mul, square};

    #[test]
    fn multiplication_is_commutative_and_associative() {
        for a in [0_u8, 1, 2, 3, 0x1B, 0x80, 0xFE, 0xFF] {
            for b in [0_u8, 1, 5, 0x11, 0x7F, 0xAB, 0xFF] {
                assert_eq!(mul(a, b), mul(b, a));
                for c in [0_u8, 2, 0x40, 0xFF] {
                    assert_eq!(mul(mul(a, b), c), mul(a, mul(b, c)));
                }
            }
        }
    }

    #[test]
    fn inverse_roundtrips_for_all_nonzero_elements() {
        for value in 1..=u8::MAX {
            assert_eq!(mul(value, inverse(value)), 1, "value {value:#04x}");
        }
        assert_eq!(inverse(0), 0);
    }

    #[test]
    fn alpha_generates_the_multiplicative_group() {
        let mut seen = [false; 256];
        for exponent in 0..ORDER {
            let element = alpha_pow(exponent);
            assert_ne!(element, 0);
            let slot = seen.get_mut(usize::from(element));
            match slot {
                Some(flag) => {
                    assert!(!*flag, "duplicate at {exponent}");
                    *flag = true;
                }
                None => return,
            }
        }
        assert_eq!(alpha_pow(0), 1);
        assert_eq!(alpha_pow(1), ALPHA);
        assert_eq!(alpha_pow(ORDER), 1);
    }

    #[test]
    fn squaring_matches_multiplication() {
        for value in 0..=u8::MAX {
            assert_eq!(square(value), mul(value, value));
        }
    }
}
