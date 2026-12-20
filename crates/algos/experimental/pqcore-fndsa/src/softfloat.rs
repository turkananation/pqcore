//! Integer-only binary64 arithmetic.
//!
//! This is a port of the Falcon reference implementation's software
//! floating-point layer: every value is a 64-bit IEEE-754 binary64 pattern and
//! every operation (add, multiply, divide, square root) is performed with
//! integer arithmetic on the significand and exponent, with the same
//! round-to-nearest-even behaviour as hardware binary64. No floating-point
//! instruction is used.
//!
//! The type exists because key generation's NTRU solver spans thousands of
//! bits of dynamic range, which plain fixed point cannot represent. Signing
//! keeps the faster [`crate::fp::Fp`] fixed-point representation.
//!
//! The reference assumes finite, non-subnormal operands; values that leave
//! that range produce the same deterministic clamped results as the reference.

/// A binary64 value stored as its bit pattern.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct SoftF64(u64);

#[allow(clippy::should_implement_trait)]
impl SoftF64 {
    /// The value zero.
    pub const ZERO: Self = Self(0);
    /// The value one.
    pub const ONE: Self = Self(0x3FF0_0000_0000_0000);

    /// Wraps a raw binary64 bit pattern.
    pub const fn from_bits(bits: u64) -> Self {
        Self(bits)
    }

    /// Returns the raw binary64 bit pattern.
    pub const fn to_bits(self) -> u64 {
        self.0
    }

    /// Returns `true` for a zero bit pattern (either sign).
    pub const fn is_zero(self) -> bool {
        self.0 & 0x7FFF_FFFF_FFFF_FFFF == 0
    }

    /// Wraps a 64-bit integer value.
    pub fn of(value: i64) -> Self {
        Self::scaled(value, 0)
    }

    /// Computes `value * 2^exponent`.
    pub fn scaled(value: i64, exponent: i32) -> Self {
        let sign = (value as u64 >> 63) as i32;
        let mut magnitude = value;
        magnitude ^= -(sign as i64);
        magnitude = magnitude.wrapping_add(sign as i64);
        let mut mantissa = magnitude as u64;
        let mut exp = 9_i32.wrapping_add(exponent);
        let (normalized, normalized_exp) = norm64(mantissa, exp);
        mantissa = normalized;
        exp = normalized_exp;
        mantissa |= u64::from((mantissa as u32) & 0x1FF).wrapping_add(0x1FF);
        mantissa >>= 9;
        let nonzero = u32::try_from(((magnitude as u64) | (magnitude as u64).wrapping_neg()) >> 63)
            .unwrap_or(0);
        mantissa &= 0_u64.wrapping_sub(u64::from(nonzero));
        exp &= 0_i32.wrapping_sub(i32::try_from(nonzero).unwrap_or(0));
        pack(sign, exp, mantissa)
    }

    /// Addition.
    pub fn add(self, other: Self) -> Self {
        let mut x = self.0;
        let mut y = other.0;
        let mask = (1_u64 << 63).wrapping_sub(1);
        let za = (x & mask).wrapping_sub(y & mask);
        let ctl = u32::try_from(za >> 63).unwrap_or(0)
            | (1_u32.wrapping_sub(u32::try_from(za.wrapping_neg() >> 63).unwrap_or(0))
                & u32::try_from(x >> 63).unwrap_or(0));
        let swap = (x ^ y) & 0_u64.wrapping_sub(u64::from(ctl));
        x ^= swap;
        y ^= swap;

        let mut ex = i32::try_from(x >> 52).unwrap_or(0);
        let sx = ex >> 11;
        ex &= 0x7FF;
        let m = u64::from(u32::try_from(ex.wrapping_add(0x7FF) >> 11).unwrap_or(0)) << 52;
        let mut xu = ((x & ((1_u64 << 52).wrapping_sub(1))) | m) << 3;
        ex -= 1078;
        let mut ey = i32::try_from(y >> 52).unwrap_or(0);
        let sy = ey >> 11;
        ey &= 0x7FF;
        let m = u64::from(u32::try_from(ey.wrapping_add(0x7FF) >> 11).unwrap_or(0)) << 52;
        let mut yu = ((y & ((1_u64 << 52).wrapping_sub(1))) | m) << 3;
        ey -= 1078;

        let mut shift = ex.wrapping_sub(ey);
        yu &= 0_u64.wrapping_sub(u64::from(as_u32(shift.wrapping_sub(60)) >> 31));
        shift &= 63;
        let sticky = ulsh(1, u32::try_from(shift).unwrap_or(0)).wrapping_sub(1);
        yu |= (yu & sticky).wrapping_add(sticky);
        yu = ursh(yu, u32::try_from(shift).unwrap_or(0));

        xu = xu.wrapping_add(
            yu.wrapping_sub((yu << 1) & 0_u64.wrapping_sub(u64::from((sx ^ sy) as u32))),
        );
        let (normalized, normalized_exp) = norm64(xu, ex);
        xu = normalized;
        ex = normalized_exp;
        xu |= u64::from((xu as u32) & 0x1FF).wrapping_add(0x1FF);
        xu >>= 9;
        ex = ex.wrapping_add(9);
        pack(sx, ex, xu)
    }

    /// Subtraction.
    pub fn sub(self, other: Self) -> Self {
        self.add(other.neg())
    }

    /// Negation.
    pub fn neg(self) -> Self {
        Self(self.0 ^ (1_u64 << 63))
    }

    /// Halving (exact exponent decrement).
    pub fn half(self) -> Self {
        let mut x = self.0.wrapping_sub(1_u64 << 52);
        let t = (u32::try_from((x >> 52) & 0x7FF)
            .unwrap_or(0)
            .wrapping_add(1))
            >> 11;
        x &= u64::from(t).wrapping_sub(1);
        Self(x)
    }

    /// Doubling (exact exponent increment).
    pub fn double(self) -> Self {
        let x = self.0;
        let increment = ((u32::try_from((x >> 52) & 0x7FF)
            .unwrap_or(0)
            .wrapping_add(0x7FF))
            >> 11) as u64;
        Self(x.wrapping_add(increment << 52))
    }

    /// Multiplication.
    pub fn mul(self, other: Self) -> Self {
        let x = self.0;
        let y = other.0;
        let xu = (x & ((1_u64 << 52).wrapping_sub(1))) | (1_u64 << 52);
        let yu = (y & ((1_u64 << 52).wrapping_sub(1))) | (1_u64 << 52);
        let x0 = (xu as u32) & 0x01FF_FFFF;
        let x1 = u32::try_from(xu >> 25).unwrap_or(0);
        let y0 = (yu as u32) & 0x01FF_FFFF;
        let y1 = u32::try_from(yu >> 25).unwrap_or(0);
        let mut w = u64::from(x0).wrapping_mul(u64::from(y0));
        let z0 = (w as u32) & 0x01FF_FFFF;
        let mut z1 = u32::try_from(w >> 25).unwrap_or(0);
        w = u64::from(x0).wrapping_mul(u64::from(y1));
        z1 = z1.wrapping_add((w as u32) & 0x01FF_FFFF);
        let mut z2 = u32::try_from(w >> 25).unwrap_or(0);
        w = u64::from(x1).wrapping_mul(u64::from(y0));
        z1 = z1.wrapping_add((w as u32) & 0x01FF_FFFF);
        z2 = z2.wrapping_add(u32::try_from(w >> 25).unwrap_or(0));
        let mut zu = u64::from(x1).wrapping_mul(u64::from(y1));
        z2 = z2.wrapping_add(z1 >> 25);
        z1 &= 0x01FF_FFFF;
        zu = zu.wrapping_add(u64::from(z2));
        zu |= u64::from(((z0 | z1).wrapping_add(0x01FF_FFFF)) >> 25);
        let zv = (zu >> 1) | (zu & 1);
        w = zu >> 55;
        zu ^= (zu ^ zv) & w.wrapping_neg();
        let ex = i32::try_from((x >> 52) & 0x7FF).unwrap_or(0);
        let ey = i32::try_from((y >> 52) & 0x7FF).unwrap_or(0);
        let e = ex
            .wrapping_add(ey)
            .wrapping_sub(2100)
            .wrapping_add(i32::try_from(w).unwrap_or(0));
        let s = i32::try_from((x ^ y) >> 63).unwrap_or(0);
        let d = ((ex.wrapping_add(0x7FF)) & (ey.wrapping_add(0x7FF))) >> 11;
        zu &= 0_u64.wrapping_sub(u64::from(u32::try_from(d).unwrap_or(0)));
        pack(s, e, zu)
    }

    /// Squaring.
    pub fn sqr(self) -> Self {
        self.mul(self)
    }

    /// Division.
    pub fn div(self, other: Self) -> Self {
        let x = self.0;
        let y = other.0;
        let mut xu = (x & ((1_u64 << 52).wrapping_sub(1))) | (1_u64 << 52);
        let yu = (y & ((1_u64 << 52).wrapping_sub(1))) | (1_u64 << 52);
        let mut q: u64 = 0;
        for _ in 0..55 {
            let b = xu.wrapping_sub(yu).wrapping_shr(63).wrapping_sub(1);
            xu = xu.wrapping_sub(b & yu);
            q |= b & 1;
            xu <<= 1;
            q <<= 1;
        }
        q |= (xu | xu.wrapping_neg()) >> 63;
        let q2 = (q >> 1) | (q & 1);
        let w = q >> 55;
        q ^= (q ^ q2) & w.wrapping_neg();
        let ex = i32::try_from((x >> 52) & 0x7FF).unwrap_or(0);
        let ey = i32::try_from((y >> 52) & 0x7FF).unwrap_or(0);
        let e = ex
            .wrapping_sub(ey)
            .wrapping_sub(55)
            .wrapping_add(i32::try_from(w).unwrap_or(0));
        let mut s = i32::try_from((x ^ y) >> 63).unwrap_or(0);
        let d = (ex.wrapping_add(0x7FF)) >> 11;
        s &= d;
        let e = e & d.wrapping_neg();
        let q = q & 0_u64.wrapping_sub(u64::from(u32::try_from(d).unwrap_or(0)));
        pack(s, e, q)
    }

    /// Reciprocal.
    pub fn inv(self) -> Self {
        Self::ONE.div(self)
    }

    /// Square root (non-negative operand).
    pub fn sqrt(self) -> Self {
        let x = self.0;
        let mut xu = (x & ((1_u64 << 52).wrapping_sub(1))) | (1_u64 << 52);
        let ex = i32::try_from((x >> 52) & 0x7FF).unwrap_or(0);
        let mut e = ex.wrapping_sub(1023);
        xu = xu.wrapping_add(xu & 0_u64.wrapping_sub(u64::from((e & 1) as u32)));
        e >>= 1;
        xu <<= 1;
        let mut q: u64 = 0;
        let mut s: u64 = 0;
        let mut r: u64 = 1_u64 << 53;
        for _ in 0..54 {
            let t = s.wrapping_add(r);
            let b = xu.wrapping_sub(t).wrapping_shr(63).wrapping_sub(1);
            s = s.wrapping_add((r << 1) & b);
            xu = xu.wrapping_sub(t & b);
            q = q.wrapping_add(r & b);
            xu <<= 1;
            r >>= 1;
        }
        q <<= 1;
        q |= (xu | xu.wrapping_neg()) >> 63;
        e = e.wrapping_sub(54);
        q &= 0_u64.wrapping_sub(u64::from(
            u32::try_from(ex.wrapping_add(0x7FF) >> 11).unwrap_or(0),
        ));
        pack(0, e, q)
    }

    /// Comparison: returns `true` when `self < other`.
    pub fn lt(self, other: Self) -> bool {
        let x = self.0;
        let y = other.0;
        let xi = i64::from_ne_bytes(x.to_ne_bytes());
        let yi = i64::from_ne_bytes(y.to_ne_bytes());
        let less = xi < yi;
        let greater = xi > yi;
        less ^ ((less ^ greater) & ((x & y) >> 63 != 0))
    }

    /// Rounds to the nearest integer, ties to even.
    pub fn rint(self) -> i64 {
        let x = self.0;
        let mut m = ((x << 10) | (1_u64 << 62)) & ((1_u64 << 63).wrapping_sub(1));
        let mut e = 1085_i32.wrapping_sub(i32::try_from((x >> 52) & 0x7FF).unwrap_or(0));
        m &= 0_u64.wrapping_sub(u64::from(as_u32(e.wrapping_sub(64)) >> 31));
        e &= 63;
        let d = ulsh(m, 63_u32.wrapping_sub(u32::try_from(e).unwrap_or(0)));
        let dd = (d as u32) | ((u32::try_from(d >> 32).unwrap_or(0)) & 0x1FFF_FFFF);
        let f = u32::try_from(d >> 61).unwrap_or(0) | (dd.wrapping_neg() | dd).wrapping_shr(31);
        m = ursh(m, u32::try_from(e).unwrap_or(0))
            .wrapping_add(u64::from((0xC8_u32 >> (f & 7)) & 1));
        let s = u32::try_from(x >> 63).unwrap_or(0);
        let value = i64::from_ne_bytes(m.to_ne_bytes());
        (value ^ -(s as i64)).wrapping_add(s as i64)
    }

    /// Truncates towards zero.
    pub fn trunc(self) -> i64 {
        let x = self.0;
        let e = i32::try_from((x >> 52) & 0x7FF).unwrap_or(0);
        let mut xu = ((x << 10) | (1_u64 << 62)) & ((1_u64 << 63).wrapping_sub(1));
        let cc = 1085_i32.wrapping_sub(e);
        xu = ursh(xu, u32::try_from(cc & 63).unwrap_or(0));
        xu &= 0_u64.wrapping_sub(u64::from(as_u32(cc.wrapping_sub(64)) >> 31));
        let t = x >> 63;
        xu = (xu ^ t.wrapping_neg()).wrapping_add(t);
        i64::from_ne_bytes(xu.to_ne_bytes())
    }

    /// Floors towards minus infinity.
    pub fn floor(self) -> i64 {
        let x = self.0;
        let e = i32::try_from((x >> 52) & 0x7FF).unwrap_or(0);
        let t = x >> 63;
        let mut xi = i64::from_ne_bytes(
            (((x << 10) | (1_u64 << 62)) & ((1_u64 << 63).wrapping_sub(1))).to_ne_bytes(),
        );
        xi = (xi ^ -(t as i64)).wrapping_add(t as i64);
        let cc = 1085_i32.wrapping_sub(e);
        xi = irsh(xi, (cc & 63) as u32);
        xi ^= (xi ^ -(t as i64)) & -(i64::from((as_u32(63_i32.wrapping_sub(cc)) >> 31) as i32));
        xi
    }

    /// Computes `2^63 * exp(-x) * ccs` for `0 <= x < ln(2)`.
    pub fn expm_p63(self, ccs: Self) -> u64 {
        const C: [u64; 13] = [
            0x0000_0004_7411_83A3,
            0x0000_0036_548C_FC06,
            0x0000_024F_DCBF_140A,
            0x0000_171D_939D_E045,
            0x0000_D00C_F58F_6F84,
            0x0006_8068_1CF7_96E3,
            0x002D_82D8_305B_0FEA,
            0x0111_1111_0E06_6FD0,
            0x0555_5555_5507_0F00,
            0x1555_5555_5581_FF00,
            0x4000_0000_0002_B400,
            0x7FFF_FFFF_FFFF_4800,
            0x8000_0000_0000_0000,
        ];
        let mut y = C[0];
        let two63 = Self::from_bits(0x43E0_0000_0000_0000);
        let mut z = (self.mul(two63).trunc() as u64) << 1;
        for constant in C.iter().skip(1) {
            let z0 = z as u32;
            let z1 = u32::try_from(z >> 32).unwrap_or(0);
            let y0 = y as u32;
            let y1 = u32::try_from(y >> 32).unwrap_or(0);
            let mut a = u64::from(z0).wrapping_mul(u64::from(y1));
            a = a.wrapping_add(u64::from(z0).wrapping_mul(u64::from(y0)) >> 32);
            let b = u64::from(z1).wrapping_mul(u64::from(y0));
            let mut c = (a >> 32).wrapping_add(b >> 32);
            c = c.wrapping_add((u64::from(a as u32).wrapping_add(u64::from(b as u32))) >> 32);
            c = c.wrapping_add(u64::from(z1).wrapping_mul(u64::from(y1)));
            y = constant.wrapping_sub(c);
        }
        z = (ccs.mul(two63).trunc() as u64) << 1;
        let z0 = z as u32;
        let z1 = u32::try_from(z >> 32).unwrap_or(0);
        let y0 = y as u32;
        let y1 = u32::try_from(y >> 32).unwrap_or(0);
        let mut a = u64::from(z0).wrapping_mul(u64::from(y1));
        a = a.wrapping_add(u64::from(z0).wrapping_mul(u64::from(y0)) >> 32);
        let b = u64::from(z1).wrapping_mul(u64::from(y0));
        let mut result = (a >> 32).wrapping_add(b >> 32);
        result = result.wrapping_add((u64::from(a as u32).wrapping_add(u64::from(b as u32))) >> 32);
        result.wrapping_add(u64::from(z1).wrapping_mul(u64::from(y1)))
    }
}

/// Packs a sign, exponent and mantissa into binary64 with rounding.
fn pack(sign: i32, exponent: i32, mantissa: u64) -> SoftF64 {
    let mut e = exponent.wrapping_add(1076);
    let t = as_u32(e) >> 31;
    let mut m = mantissa & u64::from(t).wrapping_sub(1);
    let t = u32::try_from(m >> 54).unwrap_or(0);
    e &= i32::try_from(t).unwrap_or(0).wrapping_neg();
    let base = (u64::from(u32::try_from(sign).unwrap_or(0)) << 63) | (m >> 2);
    let mut x = base.wrapping_add(u64::from(u32::try_from(e).unwrap_or(0)) << 52);
    m &= 7;
    x = x.wrapping_add(u64::from((0xC8_u32 >> u32::try_from(m).unwrap_or(0)) & 1));
    SoftF64(x)
}

/// Normalizes a 64-bit value to the `2^63..2^64-1` range, adjusting the
/// exponent.
fn norm64(mut m: u64, mut e: i32) -> (u64, i32) {
    e = e.wrapping_sub(63);
    for (check, shift) in [
        (32_u32, 32_u32),
        (48, 16),
        (56, 8),
        (60, 4),
        (62, 2),
        (63, 1),
    ] {
        let mut nt = u32::try_from(m >> check).unwrap_or(0);
        nt = (nt | nt.wrapping_neg()) >> 31;
        let mask = u64::from(nt).wrapping_sub(1);
        m ^= (m ^ m.wrapping_shl(shift)) & mask;
        e = e.wrapping_add(i32::try_from(nt.wrapping_mul(shift)).unwrap_or(0));
    }
    (m, e)
}

/// Reinterprets a signed 32-bit value as unsigned (two's complement),
/// matching the reference's explicit C casts.
fn as_u32(value: i32) -> u32 {
    u32::from_ne_bytes(value.to_ne_bytes())
}

fn ursh(x: u64, n: u32) -> u64 {
    let mut value = x;
    value ^= (value ^ (value >> 32)) & 0_u64.wrapping_sub(u64::from(n >> 5));
    value >> (n & 31)
}

fn ulsh(x: u64, n: u32) -> u64 {
    let mut value = x;
    value ^= (value ^ (value << 32)) & 0_u64.wrapping_sub(u64::from(n >> 5));
    value << (n & 31)
}

fn irsh(x: i64, n: u32) -> i64 {
    let mut value = x;
    value ^= (value ^ (value >> 32)) & -(i64::from(n >> 5));
    value >> (n & 31)
}

impl crate::real::Real for SoftF64 {
    fn radd(self, other: Self) -> Self {
        self.add(other)
    }

    fn rsub(self, other: Self) -> Self {
        self.sub(other)
    }

    fn rmul(self, other: Self) -> Self {
        self.mul(other)
    }

    fn rdiv(self, other: Self) -> Self {
        self.div(other)
    }

    fn rsqrt(self) -> Self {
        self.sqrt()
    }

    fn rneg(self) -> Self {
        self.neg()
    }

    fn rhalf(self) -> Self {
        self.half()
    }

    fn rdouble(self) -> Self {
        self.double()
    }

    fn rlt(self, other: Self) -> bool {
        self.lt(other)
    }

    fn round(self) -> i64 {
        self.rint()
    }

    fn truncate(self) -> i64 {
        self.trunc()
    }

    fn floor_value(self) -> i64 {
        self.floor()
    }

    fn of_integer(value: i64) -> Self {
        Self::of(value)
    }

    fn scaled_integer(value: i64, exponent: i32) -> Self {
        Self::scaled(value, exponent)
    }

    fn expm_p63(self, ccs: Self) -> u64 {
        self.expm_p63(ccs)
    }

    fn gm(index: usize) -> Self {
        Self::from_bits(crate::tables::GM_BITS.get(index).copied().unwrap_or(0))
    }

    fn p2(index: usize) -> Self {
        Self::from_bits(crate::tables::P2_BITS.get(index).copied().unwrap_or(0))
    }

    fn inv_sigma(index: usize) -> Self {
        Self::from_bits(
            crate::tables::INV_SIGMA_BITS
                .get(index)
                .copied()
                .unwrap_or(0),
        )
    }

    fn sigma_min(index: usize) -> Self {
        Self::from_bits(
            crate::tables::SIGMA_MIN_BITS
                .get(index)
                .copied()
                .unwrap_or(0),
        )
    }

    fn q_value() -> Self {
        Self::from_bits(crate::tables::Q_BITS)
    }

    fn inverse_of_q() -> Self {
        Self::from_bits(crate::tables::INVERSE_OF_Q_BITS)
    }

    fn inv_2sqrsigma0() -> Self {
        Self::from_bits(crate::tables::INV_2SQRSIGMA0_BITS)
    }

    fn log_two() -> Self {
        Self::from_bits(crate::tables::LOG2_BITS)
    }

    fn inverse_log_two() -> Self {
        Self::from_bits(crate::tables::INV_LOG2_BITS)
    }

    fn bnorm_max() -> Self {
        Self::from_bits(crate::tables::BNORM_MAX_BITS)
    }

    fn one() -> Self {
        Self::ONE
    }

    fn zero() -> Self {
        Self::ZERO
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn integers_roundtrip() {
        for value in [0_i64, 1, -1, 12_289, -12_289, i64::from(i32::MAX)] {
            let encoded = SoftF64::of(value);
            assert_eq!(encoded.trunc(), value, "value {value}");
            assert_eq!(encoded.rint(), value, "value {value}");
            assert_eq!(encoded.floor(), value, "value {value}");
        }
    }

    #[test]
    fn known_bit_patterns() {
        // Reference binary64 encodings of exact integers.
        for (value, bits) in [
            (0_i64, 0x0000_0000_0000_0000_u64),
            (1, 0x3FF0_0000_0000_0000),
            (-1, 0xBFF0_0000_0000_0000),
            (2, 0x4000_0000_0000_0000),
            (12_289, 0x40C8_0080_0000_0000),
            (-12_289, 0xC0C8_0080_0000_0000),
            (i64::from(i32::MAX), 0x41DF_FFFF_FFC0_0000),
        ] {
            assert_eq!(SoftF64::of(value).to_bits(), bits, "value {value}");
        }
    }

    #[test]
    fn arithmetic_matches_known_values() {
        let three = SoftF64::of(3);
        let two = SoftF64::of(2);
        assert_eq!(three.add(two).rint(), 5);
        assert_eq!(three.sub(two).rint(), 1);
        assert_eq!(three.mul(two).rint(), 6);
        assert_eq!(three.div(two).rint(), 2);
        assert_eq!(SoftF64::of(4).sqrt().rint(), 2);
        assert!(two.lt(three));
        assert!(!three.lt(two));
        assert!(three.neg().lt(two));
    }

    const ADD_CASES: [(u64, u64, u64); 128] = [
        (0x3dd32d2335df4552, 0x3888dd5ae3c45eb9, 0x3dd32d2335df4552),
        (0x3c8f53667996eed4, 0x3b8299d828cea893, 0x3c8f5379136f17a3),
        (0x448c9ae76aeb1026, 0x38c096810dda31fd, 0x448c9ae76aeb1026),
        (0x3e20ba5cd9cfcdc8, 0x3a4091117d6ce577, 0x3e20ba5cd9cfcdc8),
        (0x39c1bf36eba4e03a, 0x39f922c6e861b181, 0x39fb5aadc5d64d88),
        (0x3bbfaef9e3b7b3fc, 0x42c41c0ab2a8289b, 0x42c41c0ab2a8289b),
        (0x3a897f2e7152898e, 0x3f50dcb70ccd2145, 0x3f50dcb70ccd2145),
        (0x3bac0d6bd4209570, 0x3fd17db3a57455ff, 0x3fd17db3a57455ff),
        (0x3aabb33884ef2022, 0x43a47112c22b0549, 0x43a47112c22b0549),
        (0x4067f48f3013a624, 0x397dd69a8d3b91a3, 0x4067f48f3013a624),
        (0x3ec7b9497ffef7f6, 0x3d11c32b4e6a218d, 0x3ec7b94982375d60),
        (0x3d12b586c9c55a18, 0x387eff1de6c23f87, 0x3d12b586c9c55a18),
        (0x3959f9e0f2a3a50a, 0x396e5968d3dd7a11, 0x3975ab2ca697a64b),
        (0x3e46ed292cc9654c, 0x40f6b29a454b03ab, 0x40f6b29a454b0689),
        (0x4173a3cc42effb5e, 0x3ae0976eff0052d5, 0x4173a3cc42effb5e),
        (0x3e5541bb6586bbc0, 0x3f6618b5edfac20f, 0x3f6618c08ed874d2),
        (0x3d6d71bb997c0ef2, 0x424efccc087a2fd9, 0x424efccc087a2fd9),
        (0x3994960857eb9174, 0x3ce63b42617c9eb3, 0x3ce63b42617c9eb4),
        (0x43d512a36f3933c6, 0x445a5fdecf62d51d, 0x445a74f172d20e51),
        (0x3da4046f19615a68, 0x39e0116637e5fd97, 0x3da4046f19615a68),
        (0x3fd98fe25085fdda, 0x3b8118e50fc646a1, 0x3fd98fe25085fdda),
        (0x3a3e68420200ca9c, 0x3f36421ff2da82bb, 0x3f36421ff2da82bb),
        (0x3c8c6373a982412e, 0x4270f92af968c865, 0x4270f92af968c865),
        (0x42bc5d036905d610, 0x3ece42f4a9f0121f, 0x42bc5d036905d610),
        (0x42108a5dafa311c2, 0x3fd6f261aacade69, 0x42108a5dafa480e8),
        (0x3ca758f44083b0c4, 0x43d6d203b552cfc3, 0x43d6d203b552cfc3),
        (0x3a4cbd41bc86c396, 0x43427272546d4cad, 0x43427272546d4cad),
        (0x43de46440458ceb8, 0x3c002f02baa91fa7, 0x43de46440458ceb8),
        (0x3dfdafc3ae08eaaa, 0x3953acf808551731, 0x3dfdafc3ae08eaaa),
        (0x3a20d340b062e3ec, 0x3ff6bb13c037a5cb, 0x3ff6bb13c037a5cb),
        (0x3e5b309e1f965afe, 0x38fa952279cf81f5, 0x3e5b309e1f965afe),
        (0x4404a968b1f2e460, 0x416386392a45462f, 0x4404a968b1f2e942),
        (0x3c7dbcee90c12892, 0x391eed60317610f9, 0x3c7dbcee90c12892),
        (0x39ab147808810414, 0x3b57a8a1c6bf24d3, 0x3b57a8a1ca21b3d4),
        (0x405562cdcd14a766, 0x42db160ef972883d, 0x42db160ef9729da0),
        (0x39f810b509a0b708, 0x3e1058614b1ca5b7, 0x3e1058614b1ca5b7),
        (0x3b5d0ee629296b7a, 0x3ce5b5d58602ebc1, 0x3ce5b5d5948a5ed6),
        (0x3973a2207c34b13c, 0x3b2b5fa7e8836cdb, 0x3b2b5fa7eaf7b0eb),
        (0x3ee0cfaa68f948ce, 0x3d3cc5719e3d7f85, 0x3ee0cfaa6c91f702),
        (0x424217fffee2e6b0, 0x3e28b66dda2b5e3f, 0x424217fffee2e6b0),
        (0x3fa5845563735362, 0x3c0e49f24914c789, 0x3fa5845563735362),
        (0x42dd08c0edc88b64, 0x41197b0e12029de3, 0x42dd08c0ef603c45),
        (0x3cba7733b74fdf36, 0x3fe433c5c29b87cd, 0x3fe433c5c29b87d0),
        (0x3c3564ad3b6e1358, 0x3ac3a9b567918fc7, 0x3c3564ad62c17e27),
        (0x3fd6bf262524804a, 0x393e8af73d88c451, 0x3fd6bf262524804a),
        (0x4478b19af0fb328c, 0x39d2b919ed1ed7eb, 0x4478b19af0fb328c),
        (0x41b2fd0c62b80a9e, 0x3d3fa9b0b4fbc115, 0x41b2fd0c62b80a9e),
        (0x401701e249aadd00, 0x3d9085e04f135a4f, 0x401701e249aaed86),
        (0x38483c1d7b969232, 0x42f5a9d152800219, 0x42f5a9d152800219),
        (0x3c7f64bd9d7f46b4, 0x39c9b3ab619e3af3, 0x3c7f64bd9d7f49ea),
        (0x3e69d95c12e56b06, 0x3e9401692c514b5d, 0x3e973c94aeadf8be),
        (0x3e47b9018f35e3a8, 0x3e22454c4098ddd7, 0x3e4c4a549f5c1b1e),
        (0x3fa263921a77291a, 0x3994406f5fdfa0e1, 0x3fa263921a77291a),
        (0x3cebfc1b317b67dc, 0x3d01ab27a5aae6fb, 0x3d08aa2e7209c0f2),
        (0x43883bd0d31fa06e, 0x3e22e84fcc9346a5, 0x43883bd0d31fa06e),
        (0x422361b5175fc750, 0x3e2bd1e758ae3a5f, 0x422361b5175fc750),
        (0x3e574b972a47e502, 0x3fa1e039f2d0c0a9, 0x3fa1e03aad2d79fb),
        (0x4032e38b840a3604, 0x3c8be234de52fc03, 0x4032e38b840a3604),
        (0x39f6aab9c8c24ad6, 0x3bc04faabb3cd2ed, 0x3bc04faabbf228bb),
        (0x3fa630132dad27f8, 0x3b3ed6c4c9038fe7, 0x3fa630132dad27f8),
        (0x3ec2613566de65ea, 0x3f1de7bf2a408171, 0x3f1e7ac8d57774a0),
        (0x3ed540e547ba512c, 0x3d8be6a850089a0b, 0x3ed540e626ef93ac),
        (0x42c4397539bd0a3e, 0x392f5bb643cd1035, 0x42c4397539bd0a3e),
        (0x3b31baa6c856a5a0, 0x3dcff8ed10ecfe6f, 0x3dcff8ed10ed074c),
        (0x3a7c938c8de44bd2, 0x4103fde4a3600339, 0x4103fde4a3600339),
        (0x3f0d06981d0e5954, 0x42ec0a491f21e113, 0x42ec0a491f21e113),
        (0x39d86aabe3137ea6, 0x4339f07c8c471e7d, 0x4339f07c8c471e7d),
        (0x43a1cd65c2c8e048, 0x3c26202bc5e2a5f7, 0x43a1cd65c2c8e048),
        (0x3865e8f71d5736ba, 0x3e53e53176246601, 0x3e53e53176246601),
        (0x42f4c27174fcee7c, 0x3c563c49a058f11b, 0x42f4c27174fcee7c),
        (0x393674139f5d480e, 0x3e5a142659b21dc5, 0x3e5a142659b21dc5),
        (0x3bf121dee82477f0, 0x3fa7cadcec00a67f, 0x3fa7cadcec00a67f),
        (0x3f1a9b8a6208c6a2, 0x3ae1760241c6c9c9, 0x3f1a9b8a6208c6a2),
        (0x3997b1764370b0a4, 0x3e336a99394bea23, 0x3e336a99394bea23),
        (0x3a96a2b35d460676, 0x445abeb6e4992e0d, 0x445abeb6e4992e0d),
        (0x3e84c029cdbe0c98, 0x3e6a41fbde872007, 0x3e8b50a8c55fd49a),
        (0x4235f78cd61e9b8a, 0x410572b949444e91, 0x4235f78f8475c4b3),
        (0x447180fb81c83fcc, 0x38bd9070d0fcec2b, 0x447180fb81c83fcc),
        (0x3a8e0fe2660d59de, 0x3bbf5764bd8b6f55, 0x3bbf57687f87bc17),
        (0x425f1f627d9e3e40, 0x3b33e4f5c85a328f, 0x425f1f627d9e3e40),
        (0x3ddd3bbccf925572, 0x395b953c9fde1459, 0x3ddd3bbccf925572),
        (0x3f9e2c6781563bf4, 0x3b9f9dbbd0521733, 0x3f9e2c6781563bf4),
        (0x3e4ab07cf406e246, 0x3a171001c19c019d, 0x3e4ab07cf406e246),
        (0x407717baf101ace8, 0x3b05af01ac81fe17, 0x407717baf101ace8),
        (0x4185a8817eb1945a, 0x397ea95465993b21, 0x4185a8817eb1945a),
        (0x3d3e96460de1451c, 0x3c4b713fb2958b3b, 0x3d3e967cf060aa47),
        (0x3a470908191a3fae, 0x39d487241ee204e5, 0x3a473216615803b8),
        (0x3d975b6c5ad8f890, 0x3bf189fffeaaa29f, 0x3d975b6c5f3b7890),
        (0x3ee7c0603c9df842, 0x4009c3bb13bee2e9, 0x4009c3c103d6f210),
        (0x3cd2d2996023fb44, 0x38a235a425f56843, 0x3cd2d2996023fb44),
        (0x3d1a7abef5431216, 0x3de39a0268f8992d, 0x3de39ad63ef04346),
        (0x3f9e77124248c138, 0x432bfd23cba44027, 0x432bfd23cba44027),
        (0x3b0b795029cd212a, 0x3bfea9f1d95c2bb1, 0x3bfeaa28cbfc7f4b),
        (0x449c9791e04cfe6c, 0x3a2f8fbdbc03ce4b, 0x449c9791e04cfe6c),
        (0x3aa62ec33d10f97e, 0x3a081734bd7ede75, 0x3aa634c90a405936),
        (0x3f524d396d29a6e0, 0x3f2147e771e2f6af, 0x3f5476365b6605b6),
        (0x3ca2c3c61c88af12, 0x3e4e4b2b07c23579, 0x3e4e4b2b0c732700),
        (0x3e3ff116b87eee94, 0x3b4532bd2a36dd53, 0x3e3ff116b87eeebe),
        (0x42681deb102795e6, 0x3a3113ccf897f4bd, 0x42681deb102795e6),
        (0x44099c2c9a884988, 0x3d19040ee9fee637, 0x44099c2c9a884988),
        (0x42965992df6e41fa, 0x3c71bedc8f062041, 0x42965992df6e41fa),
        (0x387b22c937506bbc, 0x41839d251a68b55b, 0x41839d251a68b55b),
        (0x3aaa94e61fbe874e, 0x3ecefc77f96afc05, 0x3ecefc77f96afc05),
        (0x40af60490d254930, 0x39c8fbb99f342ebf, 0x40af60490d254930),
        (0x3ab13bedbfef79e2, 0x3f4999cc8a810c09, 0x3f4999cc8a810c09),
        (0x38fd9b6d024c15e4, 0x41e6f7a88b577663, 0x41e6f7a88b577663),
        (0x434bddb425216db6, 0x3c7f1c99f6a3144d, 0x434bddb425216db6),
        (0x3ce3d064e5f545d8, 0x3cf8fac5d7e2f047, 0x3d01717c256ec99a),
        (0x3f5ea5456cd1f6ca, 0x3d478ea9dd5018d1, 0x3f5ea5456cddbe1f),
        (0x3f2dfbdf18708d0c, 0x3e9d4d53c125406b, 0x3f2e0a85c2511fac),
        (0x3adc68a6a82fe91e, 0x42f73d97e2ef5d95, 0x42f73d97e2ef5d95),
        (0x3e9a45114ea0df80, 0x433f0507ae0f4acf, 0x433f0507ae0f4acf),
        (0x393978b124af58b2, 0x3a3c3b82ded46699, 0x3a3c3b9c57858b48),
        (0x3d0d7b05a4b07134, 0x44369aa1c5d83373, 0x44369aa1c5d83373),
        (0x38e6e86815dd9986, 0x3d0830bfe182f7dd, 0x3d0830bfe182f7dd),
        (0x447796c27404b628, 0x392e851597e15e57, 0x447796c27404b628),
        (0x3d40661c34753f9a, 0x3911b9ac17331561, 0x3d40661c34753f9a),
        (0x3c985f62a072625c, 0x42407f6079da6f7b, 0x42407f6079da6f7b),
        (0x392255c226b21eee, 0x3ccf8e82ca950325, 0x3ccf8e82ca950325),
        (0x385e622750b169d0, 0x446eb9ac80254adf, 0x446eb9ac80254adf),
        (0x42b40f85c5e54b82, 0x38d401e90bd54529, 0x42b40f85c5e54b82),
        (0x3c34de3346110084, 0x42cfb585347a1483, 0x42cfb585347a1483),
        (0x3d86b91d95491956, 0x4458b5f0bfe09f6d, 0x4458b5f0bfe09f6d),
        (0x3ba32d3b476b9a78, 0x3985e1ed6ecb3067, 0x3ba32d3b477112f3),
        (0x400978eefe151c6a, 0x3e7b7ae91be815f1, 0x400978ef0bd290f8),
        (0x43006f46535aebac, 0x3981cd53f469428b, 0x43006f46535aebac),
        (0x40d7e8f524d228be, 0x40ec1faad124ecb5, 0x40f40a12b1c7008a),
        (0x418e9adb8dabe820, 0x43a86af6c1672eef, 0x43a86af6c16ed5a6),
    ];
    const MUL_CASES: [(u64, u64, u64); 128] = [
        (0x42f7f1d16bee5252, 0x3fad146a6cdca7b9, 0x42b5c26c8f2e63e0),
        (0x3a948bf31c12c3d4, 0x3dab157b203e1993, 0x385163e005dc8822),
        (0x3ada25b5f790ed26, 0x3ef367bbb0a50afd, 0x39dfb64d92d1147e),
        (0x425cb5ea661ef2c8, 0x40deab9af3b16677, 0x434b8482e26b5a90),
        (0x43037437c6ae8d3a, 0x3bdf2594e6e81a81, 0x3ef2ef6eeed93520),
        (0x3dbbdedb6c6f28fc, 0x41880405d6f2b99b, 0x3f54eaa582c8f7fb),
        (0x42509cc7355d068e, 0x44a90a0977a81a45, 0x4709ff63144f5575),
        (0x449ae04a2b255a70, 0x3a118d36f805f6ff, 0x3ebd7b83b10cbd7b),
        (0x3bb02ad2fc676d22, 0x420be15f41838e49, 0x3dcc2bfe816398c5),
        (0x41c521623b9abb24, 0x431feb46d06542a3, 0x44f513b315c65bde),
        (0x3d7265b3022214f6, 0x3b45ad527af93a8d, 0x38c8ecc568ef3de9),
        (0x39af1d3a2953bf18, 0x3affdaea1fe50087, 0x34bef92b18fef3dd),
        (0x425e6ca5907e920a, 0x3fb298101fec2311, 0x4221adb08862169b),
        (0x3ae643012e341a4c, 0x3a69441dcdd7d4ab, 0x356193bc0a875ad5),
        (0x42747daac45fb85e, 0x3a6300e72f678bd5, 0x3ce85662dc38dfc6),
        (0x3d3041df49f2c0c0, 0x399bd2b19472a30f, 0x36dc453dcf0025e5),
        (0x42dd021f4a2d9bf2, 0x3ea1292d3da2f8d9, 0x418f1ce8b4b61b23),
        (0x3ed5fde6e8cde674, 0x3e675d399a708fb3, 0x3d500e8f74cf2562),
        (0x3cd39ee0bba990c6, 0x404ea1931e462e1d, 0x3d32c8043f077d6f),
        (0x3ea412028d7eff68, 0x3e53fe295ef6fe97, 0x3d091434d5d33d39),
        (0x3a0ef4c333022ada, 0x3dd7fd6aaaed2fa1, 0x37f73512a41530bf),
        (0x43c0ab88326ebf9c, 0x38becd389bb993bb, 0x3c900bb80d18c9b5),
        (0x38f49270e7273e2e, 0x43173266e9ec4165, 0x3c1dd3503f6ed5db),
        (0x4463724f56291b10, 0x386c4af5015e331f, 0x3ce13192a6df73bc),
        (0x3e477fb1e55ddec2, 0x3d659c6c1953e769, 0x3bbfbd5546ab1413),
        (0x4404030de71145c4, 0x392a9bc9f22100c3, 0x3d40a3e861b05481),
        (0x3c91c4d33c146096, 0x3bebd6556234e5ad, 0x388eea2bd1586f45),
        (0x3b2aa49b8255b3b8, 0x3995d5119eb860a7, 0x34d22d6c643ca86d),
        (0x3c9ef4b22af657aa, 0x4234766a38244031, 0x3ee3cb7c6cb5daaa),
        (0x3a696ac9ba2418ec, 0x3db8b4312978f6cb, 0x38339f3706c7e9b6),
        (0x3a4676112c4097fe, 0x3dd37fd5a8ff3af5, 0x382b5fa97dde9316),
        (0x3878f603571d6960, 0x401dd793b3b9a72f, 0x38a7471b23b440a5),
        (0x3d438e91eb553592, 0x3846c60e20ef59f9, 0x359bd61e3656c97e),
        (0x4374ad1bc909d914, 0x3bc9d9ce797795d3, 0x3f50b3f90259b02d),
        (0x391fd8387c8f8466, 0x3dbf1bfc66ae613d, 0x36eef550553fb2c9),
        (0x387561e33accdc08, 0x425fc2925f3a26b7, 0x3ae538d760c92145),
        (0x39fe36f96a58187a, 0x3b028314d40a54c1, 0x35117ab1036ebe75),
        (0x41ea3072fd99263c, 0x40b9058d9636fddb, 0x42b47a6548820fc1),
        (0x3b07cfc56b78c5ce, 0x3a6876be0ea97885, 0x3582342fa5241129),
        (0x41716ff93f64abb0, 0x3d3c87423ab5ff3f, 0x3ebf175d23d773c3),
        (0x3e123b0ad6b0a062, 0x40ab3a8cc50e5089, 0x3ecf0658b6ba6a54),
        (0x43694952409ca064, 0x42d0c95d10b54ee3, 0x464a878e6e7e43f1),
        (0x3f20d2fe2787fc36, 0x4260d64c33dba0cd, 0x4191b4544f976df3),
        (0x4395ff387d197858, 0x42aac581c2cd50c7, 0x465267224c2af7e2),
        (0x386cc76828646d4a, 0x38aa45bf77586d51, 0x3127a0becaf37474),
        (0x3879dc847c52e78c, 0x3cac15104754a8eb, 0x3536b1f9cba2107f),
        (0x422b967995dcc79e, 0x39c6b3bfed33fa15, 0x3c03926ac5cb0ea0),
        (0x3a73c2183cd3e200, 0x3ca9a8594fc43b4f, 0x372faf2a27b13ed2),
        (0x3e9ac9794f4d1f32, 0x43d045192a89cb19, 0x427b3d284c783746),
        (0x38e54ee96eee9bb4, 0x41937e4de65b2bf3, 0x3a89f5ea60901cbe),
        (0x3ce2ce4b68aac806, 0x38f2a7834a25a45d, 0x35e5ecf859045b87),
        (0x3c27ec68f2b088a8, 0x3cb3e9309e02ded7, 0x38edc56809fd7c3a),
        (0x3846810cb198561a, 0x384df8a0970789e1, 0x30a513cc92c823b4),
        (0x386eaf854d165cdc, 0x3b81fb6cf872f7fb, 0x34013e580d28f515),
        (0x42644c8f85b99d6e, 0x3a79982bd727bfa5, 0x3cf03c579990ab86),
        (0x3b61f5f908800c50, 0x43aaa3bbe6955b5f, 0x3f1de781747cc4e3),
        (0x40d6a2abfa47b202, 0x3d4f8bd0ba7ac9a9, 0x3e36507cdac2d925),
        (0x419a1fbd3464cb04, 0x3be4d762872a2d03, 0x3d9103abef82c928),
        (0x3da62f4ebce4e7d6, 0x3af67ab832356bed, 0x38af2b3461c274df),
        (0x3b76609378470cf8, 0x39a95ee287abd0e7, 0x3531bdcd5019e89a),
        (0x3ca4683f37b0d2ea, 0x39fd2ee6b450aa71, 0x36b29c62459c8283),
        (0x43acbcea6de8862c, 0x385b8321cb72eb0b, 0x3c18b52985f585b4),
        (0x3e2fa0f6ce9c473e, 0x3cf97b62af4dc935, 0x3b392fb5104d4104),
        (0x3b79232236be2aa0, 0x3df6f1213d1a5f6f, 0x398205923b89feaf),
        (0x387152d849fd58d2, 0x43b763f5b23a4c39, 0x3c3953518a2eb149),
        (0x4111b5ae80a42e54, 0x403dcf10ee235213, 0x41607f3ec406fe5a),
        (0x44abe7dfc2635ba6, 0x3a4e367b0cf3f77d, 0x3f0a58e45e64f54b),
        (0x3b85b6fe6dd20548, 0x388ab129e8d926f7, 0x34221ce7590222a7),
        (0x4145adc0a1aae3ba, 0x3875ba52ecaccf01, 0x39cd70810eafe7a8),
        (0x43bbc4b2140e637c, 0x3acb05745875821b, 0x3e9772b1f287b0ad),
        (0x3ec922988d51c50e, 0x3c87c0f938af16c5, 0x3b62a870fa9bcdf1),
        (0x39bfc7b887233cf0, 0x403bb5c2eb84477f, 0x3a0b8506f276dffc),
        (0x386318234e0b13a2, 0x3e5ccf2bb36152c9, 0x36d130bd1c2311c1),
        (0x3d6901b8a291c5a4, 0x3c9354f294879b23, 0x3a0e36cf6c8f0fba),
        (0x3bcf17f508932376, 0x3e68a0bb238a470d, 0x3a47ee256621b4c2),
        (0x397330e206867198, 0x40f1c2280cdbe107, 0x3a754cd0e51f6ba5),
        (0x3e5f77ed5bc3888a, 0x42cd4e5789d4f791, 0x413cd1b983510fff),
        (0x3dced932fc0cf4cc, 0x3937f892bddbbd2b, 0x37171bbd6649fc49),
        (0x39eaf31737e716de, 0x417f7c9fa694a855, 0x3b7a8472ec4615e5),
        (0x40b948a334844340, 0x3d1dde6ef444138f, 0x3de799937e84dd4b),
        (0x43e1bdbe834de272, 0x3e1a5ab853c8dd59, 0x420d38ed47f71199),
        (0x3f8201ba985290f4, 0x3e1e90d781d80833, 0x3db1331ffb29135a),
        (0x3ba79cede0213f46, 0x40803cf077615a9d, 0x3c37f6dd3e48b435),
        (0x3939712698d951e8, 0x391485b13144ff17, 0x3260510348fcb63b),
        (0x3a6fcf042777c15a, 0x435339ba91c22421, 0x3dd31c4cab00934c),
        (0x4377761fb9a93a1c, 0x40b22fd8b0469c3b, 0x443aab0c6b36f3c2),
        (0x3924a5e26da93cae, 0x3b5d8ccd2c877de5, 0x3493112f556f3651),
        (0x38488e2444f63d90, 0x3e15c5fdd40ac39f, 0x3670b535a30ed85d),
        (0x3c38c098a3e2c542, 0x41cb59c7ad89ebe9, 0x3e1527f2e6c0488d),
        (0x407cd1f45f4b9044, 0x41f1b07d5bd59943, 0x427fdcfaf3088ded),
        (0x426c5bb02afaaf16, 0x3cf12d895222322d, 0x3f6e72206fca2db7),
        (0x3b334716ee7fa638, 0x3c19a85495e58127, 0x375ee9e42f429ec8),
        (0x396d4980eb848e2a, 0x395dcfbc56ad54b1, 0x32db48bcae8d3755),
        (0x424cedbe07e8336c, 0x43700f388a971f4b, 0x45cd094324bc7c13),
        (0x3921b89ec725367e, 0x419b552f8e509775, 0x3ace45e56782eea5),
        (0x41aef1e4d9ce2be0, 0x3b91b92c91c957af, 0x3d51239320562be3),
        (0x3cdefaa27726bc12, 0x3e3f33b4eefd7e79, 0x3b2e34dbff8aca82),
        (0x3bde3f384421c394, 0x3ad9a0ea76814e53, 0x36c8397dacddd433),
        (0x4085529a2c4c72e6, 0x3ffb619bd5b5cdbd, 0x40923ebc4f3885c7),
        (0x39319d06946e6e88, 0x43e494488cce6737, 0x3d26a7849405d480),
        (0x3bea558b83e6eefa, 0x3d4b59c2070f8941, 0x3946820b4fbf0326),
        (0x3d305152190ee0bc, 0x3b9132c85dee465b, 0x38d18a31b37c0517),
        (0x3a5a51e1a628044e, 0x41ef81deaff8f505, 0x3c59ea23d7669453),
        (0x42a7f3757fa10e30, 0x3b3ee8daceb0cfbf, 0x3df7228700c85d57),
        (0x385551a7a1b6c6e2, 0x3d1cbf56eabc9509, 0x358326ebf5e26866),
        (0x3fd19ed032ba2ae4, 0x3b93546ce41c2763, 0x3b754990ec7ad2d8),
        (0x39f6c04858838ab6, 0x3fe697db8c452d4d, 0x39f0102929e5a52c),
        (0x42f49fec2adaaad8, 0x3d07853a8a50b147, 0x400e51a04ec203ae),
        (0x3d103c7a91dbe3ca, 0x3ff2aa843da1c1d1, 0x3d12f112abe30c79),
        (0x444439bde6a2420c, 0x3c7d4b7301ad116b, 0x40d284041ea93e19),
        (0x403a334105bea61e, 0x3b407c5425c99695, 0x3b8afed808a12aa1),
        (0x439568427e43e480, 0x3dba9bacd6322bcf, 0x4161ccdaa85af613),
        (0x405f26bb756fe5b2, 0x3a69e450a7a02f99, 0x3ad93484ef66e09b),
        (0x3beaf1170639c634, 0x3bb1763d85272473, 0x37ad674217c90cd5),
        (0x3b97ec2f254cf686, 0x3dadffd2f83950dd, 0x39566d4a8905a808),
        (0x422374efb5395b28, 0x3b049c0334fd5f57, 0x3d390fe3aa0bbb31),
        (0x39333d6a4be06c9a, 0x3cd3abc1915cfe61, 0x3617a7775dc40919),
        (0x3dff15548167575c, 0x3fd531cd2374807b, 0x3de4965f6167d31d),
        (0x3e3b0bb74a361bee, 0x417c7b26c44b7c25, 0x3fc812562d45cf95),
        (0x3fb31bfc28cbaed0, 0x38bfb011adfe6bdf, 0x3882ec40c12ae110),
        (0x3b1a8339c16f1882, 0x3957fb65f0c14e29, 0x3483de9b45b3bced),
        (0x409593c5d9059584, 0x3a85acc718634583, 0x3b2d3af4ba849456),
        (0x3b515e08d995b656, 0x3c198261243b386d, 0x377bb0734d4b5055),
        (0x3f1911ecea3f7f78, 0x3d91233e75a57167, 0x3cbada44ccf03d09),
        (0x3c2e5be74db1896a, 0x3f3c7f75257a3ef1, 0x3b7b0956458ba272),
        (0x3e7ddfe1616320ac, 0x3cda700e5725938b, 0x3b68ae841743c175),
        (0x4070975b111b65be, 0x3b73558a3047a5b5, 0x3bf40c6f839d3a96),
        (0x3c2c16732d8d6d20, 0x38f6bfad26068fef, 0x3533f7ad298838c0),
    ];
    const DIV_CASES: [(u64, u64, u64); 64] = [
        (0x3e53405ba2115f52, 0x3f91a6d3e578f0b9, 0x3eb17335dbeda59b),
        (0x397308f554c298d4, 0x3ec6cb914ad18a93, 0x3a9ab8af264b92ca),
        (0x420791175d8aca26, 0x3b0afa7b3333e3fd, 0x46ebf40b436a811c),
        (0x3c380de983e217c8, 0x3ec875c78759e777, 0x3d5f781d7fefa27d),
        (0x3b82bfad684c3a3a, 0x404c0d9139728381, 0x3b2562fb95ebf993),
        (0x392c69e3b5da9dfc, 0x3e8fc42e26e14a9b, 0x3a8c9f654be07a09),
        (0x3e66396b013b838e, 0x3cc683926ec71345, 0x418f969a145b9ad2),
        (0x3c5efbe8e61e1f70, 0x42817525e87b97ff, 0x39cc65a41c9aa1b1),
        (0x4411a66050f3ba22, 0x39231bad89601749, 0x4add8ed6bdb9f61f),
        (0x3fc497d30255d024, 0x3b4395cfc7b2f3a3, 0x4470d2c81c7e20cb),
        (0x4050703a0a9931f6, 0x3c15e731f04c538d, 0x442804229b938fe7),
        (0x41827e7f8f562418, 0x40b63819076bc187, 0x40baa2a0311fa66f),
        (0x3a13c27a71ed7f0a, 0x3c1f173db8fecc11, 0x3de456685f9be848),
        (0x408793fdb552cf4c, 0x3a135b252308a5ab, 0x46637d71b0cb5191),
        (0x425efdad9aa3755e, 0x401bf43b7512c4d5, 0x4231bcfc3e5e7881),
        (0x41f23cd3a752c5c0, 0x41fbe55789ce840f, 0x3fe4ebb85b550de1),
        (0x3bba4049f4f328f2, 0x3b22153c544fc1d9, 0x40873a3001320c7a),
        (0x4471cc0a99e43b74, 0x43e7f295488880b3, 0x4077c80438ad3025),
        (0x418b27d77b6dedc6, 0x3b485ffb5eed871d, 0x4631d345ffccc3e8),
        (0x3d1e373bbd10a468, 0x4439d591056bff97, 0x38d2b6af70634d1a),
        (0x40f608f5161257da, 0x3939289acc1818a1, 0x47ac06e785ff629e),
        (0x392d2397ed90b49c, 0x3a21c651f23ca4bb, 0x3efa3acd1ae9e6a6),
        (0x395a2e2506a03b2e, 0x3e88a234b8b3ba65, 0x3ac1012b6f2b583a),
        (0x3ffc0a1711406010, 0x3dc0fce898b0541f, 0x422a68a6e34b6196),
        (0x3859e12e722cabc2, 0x3c16eb64c260f069, 0x3c32110215a7386e),
        (0x3de518e352d2dac4, 0x38e0b3aaa51331c3, 0x44f435f054835dd6),
        (0x3ecb1a9b5bf5fd96, 0x42ac54404ac07ead, 0x3c0e9db6af63d0f9),
        (0x3f18ffefb0c698b8, 0x3baf7299132ba1a7, 0x435970588942fdab),
        (0x39d543a7a577c4aa, 0x44bf020766f76931, 0x3505f1d204fcf33d),
        (0x435c15b893994dec, 0x3f3eec02615e47cb, 0x440d1063c6b5a03a),
        (0x3a1fea16e7bed4fe, 0x39d01070bf72f3f5, 0x403fc96d7beb9b24),
        (0x40e542b05f3bee60, 0x3f915344ae12082f, 0x4143a25c18552fd5),
        (0x3ece181c39fd4292, 0x4344850ee3eca2f9, 0x3b77772c9a25a423),
        (0x3c0f251133c6ae14, 0x44805009e35406d3, 0x377e8c410d97d6ee),
        (0x39800608395e6166, 0x3f885f2dd7ae3a3d, 0x39e509f0c3c1c13c),
        (0x414b96f8516d0108, 0x3864c4b254bba7b7, 0x48d54155a704ae0a),
        (0x4481750ee61ac57a, 0x39ec51ebda15bdc1, 0x4a83b9c8498c3a5b),
        (0x3a27950ed3b19b3c, 0x39a07420738e8edb, 0x4076ee9e54edd0b8),
        (0x3c7a6b6829cc42ce, 0x390e1778af597185, 0x435c1851d7479256),
        (0x3c61cfd6b7da70b0, 0x3a4df3fa7d24a03f, 0x420307740b0a12bc),
        (0x38af8f931b01ed62, 0x41091f92ed8bd989, 0x3794198ae7ed735e),
        (0x4178843a62a4b564, 0x39cd32fd478bffe3, 0x479ade4080ab0ed9),
        (0x3bcea3dd52141936, 0x40e7b8cb11dfb9cd, 0x3ad4aa8f071a2265),
        (0x3f1594781938dd58, 0x441a8165906d11c7, 0x3aea0daf1214f4ca),
        (0x3f91d9bce3385a4a, 0x3c32d808622c1651, 0x434e502a5cdbe67a),
        (0x3c3df832215e9c8c, 0x39037203722e79eb, 0x4328a8d27e4acc8b),
        (0x3f51e74cd1d5849e, 0x3878ac83deb03315, 0x46c73829adbf5ce0),
        (0x384c248f7cf0e700, 0x3b0aef7de3591c4f, 0x3d30b7971fce5e2b),
        (0x407915911117ac32, 0x3b8e2429c8179419, 0x44daa191a1d705b7),
        (0x3dc0e3307491f0b4, 0x432880e2643c1cf3, 0x3a860dd18a5042dc),
        (0x4296555065c42506, 0x40a10d527dbdfd5d, 0x41e4f4945d3c9fe9),
        (0x43578385659f2da8, 0x3f3d55173ed0dfd7, 0x4409a6f65da19dd6),
        (0x3b68cf8fbd4d831a, 0x3a254b47b83372e1, 0x4132a474ca40035d),
        (0x38b46d15876551dc, 0x39c54c64fcdf08fb, 0x3edeb07c3a65a054),
        (0x4012374bce279a6e, 0x3d0f8b53640038a5, 0x42f27aac2bb96c3a),
        (0x3924d5b69b945150, 0x3b5fc44df8607c5f, 0x3db4fcdd97b49153),
        (0x407b4933155b7f02, 0x3c698461a0a8d2a9, 0x44011bee3f2a5aa7),
        (0x3ab1ebddbdf36004, 0x393272912a255e03, 0x416f1657567552a9),
        (0x3b49a51b855b84d6, 0x3b4443cfa7f204ed, 0x3ff43f6f481df5be),
        (0x3d5bc64cc754f1f8, 0x3b5b92bf9ab811e7, 0x41f01de9f6368464),
        (0x3cd158fc7a173fea, 0x3c549b15a164d371, 0x406af0ad92737b40),
        (0x445736aef7cabb2c, 0x4466247a19813c0b, 0x3fe0c623be6938e7),
        (0x3922b796c64f843e, 0x3877ebd1a6128235, 0x409909d6ec31b531),
        (0x388a7f7adc19afa0, 0x3a1df17f1e2bc06f, 0x3e5c5166f5f8e203),
    ];
    const RINT_CASES: [(u64, i64); 64] = [
        (0x3b122ae9ee2a65d2, 0),
        (0x3a6f569678989539, 0),
        (0x446365e6a26e0354, 155),
        (0x38c7a866f848c313, 0),
        (0x4368ad5ee30738a6, 55568179907904816),
        (0x3ee77d00b564d07d, 0),
        (0x3efa1a27524f2a48, 0),
        (0x39e70d86b133a7f7, 0),
        (0x3a8c196dd49290ba, 0),
        (0x3bda65397f393801, 0),
        (0x3cada1d29bd3d87c, 0),
        (0x3cd93d304436131b, 0),
        (0x3dea07b5eb1a420e, 0),
        (0x410aac75ebf00fc5, 218511),
        (0x38f16d4e321601f0, 0),
        (0x3d0843a910ebe87f, 0),
        (0x39770c42ff2160a2, 0),
        (0x3c8eab6eb57fdbc9, 0),
        (0x3e4558fee4e6daa4, 0),
        (0x423915f5abe74c23, 107742604263),
        (0x3935ae56a2344076, 0),
        (0x3d7bd37bf33f600d, 0),
        (0x393cd0a4edc2d698, 0),
        (0x385ccd447194a207, 0),
        (0x3a7ee7b70cfc758a, 0),
        (0x407fb934df69a091, 508),
        (0x3ee016422405a9cc, 0),
        (0x4026238e7f5e8e2b, 11),
        (0x3f489a87c694d3de, 0),
        (0x43539a6bece1e155, 22071251535627604),
        (0x3af5b94a0c5e4840, 0),
        (0x3cd7ad38f711f48f, 0),
        (0x3abe9c45191d6f72, 0),
        (0x3c40d55bb137a659, 0),
        (0x3fec35f2f782e5f4, 1),
        (0x3fa66756b081f933, 0),
        (0x3dc562e4a78f9c46, 0),
        (0x4462a61966eab39d, 149),
        (0x415a128aa424f6e8, 6834731),
        (0x3f268ee4bd6c0017, 0),
        (0x3c57539ab8d1ee5a, 0),
        (0x3d0382260bef0d21, 0),
        (0x39fde8f018252f1c, 0),
        (0x3d2b993a639bad3b, 0),
        (0x402642950c0c39ae, 11),
        (0x3878c07f6070f6e5, 0),
        (0x40d5d807a5078290, 22368),
        (0x42ecbb27714ee49f, 252721169594149),
        (0x3dc80d614a3b9242, 0),
        (0x3d2e9b1e49d8f4e9, 0),
        (0x3ca24b654ba72544, 0),
        (0x436901220fd9ca43, 56304961793708568),
        (0x41a5dfee69064c16, 183498549),
        (0x3e5c75a05e0fcb2d, 0),
        (0x441ec1c4f32a8b38, 8),
        (0x3bb441af788ac227, 0),
        (0x3addbb6592cffb2a, 0),
        (0x3e48302e9b027db1, 0),
        (0x38ffd4772737686c, 0),
        (0x3ac382212fce704b, 0),
        (0x3b6027b8680d737e, 0),
        (0x3f88e5cb8e665075, 0),
        (0x3f16c5ec5166b0e0, 0),
        (0x3adef712aa93b8af, 0),
    ];

    #[test]
    fn matches_reference_binary64_add_mul_div_rint() {
        for (a, b, expected) in ADD_CASES {
            assert_eq!(
                SoftF64::from_bits(a).add(SoftF64::from_bits(b)).to_bits(),
                expected,
                "add {a:016x} {b:016x}"
            );
        }
        for (a, b, expected) in MUL_CASES {
            assert_eq!(
                SoftF64::from_bits(a).mul(SoftF64::from_bits(b)).to_bits(),
                expected,
                "mul {a:016x} {b:016x}"
            );
        }
        for (a, b, expected) in DIV_CASES {
            assert_eq!(
                SoftF64::from_bits(a).div(SoftF64::from_bits(b)).to_bits(),
                expected,
                "div {a:016x} {b:016x}"
            );
        }
        for (a, expected) in RINT_CASES {
            assert_eq!(SoftF64::from_bits(a).rint(), expected, "rint {a:016x}");
        }
    }

    #[test]
    fn half_and_double_are_exact() {
        let x = SoftF64::scaled(12345, -7);
        assert_eq!(x.double().half(), x);
        assert_eq!(x.half().double(), x);
    }
}
