//! Gaussian samplers for FN-DSA.
//!
//! The half-Gaussian table sampler and the rejection sampler are integer
//! ports of the Falcon v1.2 reference implementation. The only fixed-point
//! operations are the ones entering `exp`; the acceptance decision itself is
//! a 64-bit integer comparison.

use crate::fp::{Fp, fp_expm_p63, fp_floor, fp_half, fp_mul, fp_of, fp_sqr, fp_sub, fp_trunc};
use crate::prng::Prng;
use crate::tables::{INV_2SQRSIGMA0, INV_LOG2, LOG2, SIGMA_MIN};

/// State shared by one sampler instance.
pub struct SamplerContext {
    /// PRNG feeding the sampler.
    pub prng: Prng,
    /// `sigma_min` for the current degree.
    pub sigma_min: Fp,
}

impl SamplerContext {
    /// Creates a sampler context for `logn`.
    ///
    /// # Errors
    ///
    /// Propagates PRNG initialization failures.
    pub fn new(source: &mut pqcore_hash::ShakeReader, logn: u32) -> pqcore_types::Result<Self> {
        Ok(Self {
            prng: Prng::init(source)?,
            sigma_min: SIGMA_MIN
                .get(logn as usize)
                .copied()
                .unwrap_or(crate::fp::ONE),
        })
    }
}

/// Samples a non-negative integer from a half-Gaussian of standard
/// deviation 1.8205 using a 72-bit random value.
pub fn gaussian0_sampler(prng: &mut Prng) -> i32 {
    const DIST: [u32; 54] = [
        10_745_844, 3_068_844, 3_741_698, 5_559_083, 1_580_863, 8_248_194, 2_260_429, 13_669_192,
        2_736_639, 708_981, 4_421_575, 10_046_180, 169_348, 7_122_675, 4_136_815, 30_538,
        13_063_405, 7_650_655, 4_132, 14_505_003, 7_826_148, 417, 16_768_101, 11_363_290, 31,
        8_444_042, 8_086_568, 1, 12_844_466, 265_321, 0, 1_232_676, 13_644_283, 0, 38_047,
        9_111_839, 0, 870, 6_138_264, 0, 14, 12_545_723, 0, 0, 3_104_126, 0, 0, 28_824, 0, 0, 198,
        0, 0, 1,
    ];
    let low = prng.next_u64();
    let high = u32::from(prng.next_u8());
    let v0 = u32::try_from(low & 0xFF_FFFF).unwrap_or(0);
    let v1 = u32::try_from((low >> 24) & 0xFF_FFFF).unwrap_or(0);
    let v2 = u32::try_from(low >> 48).unwrap_or(0) | high.wrapping_shl(16);
    let mut z: i32 = 0;
    let mut index = 0_usize;
    while index < DIST.len() {
        let w0 = DIST.get(index.wrapping_add(2)).copied().unwrap_or(0);
        let w1 = DIST.get(index.wrapping_add(1)).copied().unwrap_or(0);
        let w2 = DIST.get(index).copied().unwrap_or(0);
        let mut carry = v0.wrapping_sub(w0) >> 31;
        carry = v1.wrapping_sub(w1).wrapping_sub(carry) >> 31;
        carry = v2.wrapping_sub(w2).wrapping_sub(carry) >> 31;
        z = z.wrapping_add(i32::try_from(carry).unwrap_or(0));
        index = index.wrapping_add(3);
    }
    z
}

/// Samples a bit with probability `exp(-x)` (scaled Bernoulli), where
/// `x >= 0` and `ccs` is `sigma_min / sigma`.
pub fn ber_exp(prng: &mut Prng, x: Fp, ccs: Fp) -> bool {
    // x = s*log(2) + r with 0 <= r < log(2).
    let quotient = fp_trunc(fp_mul(x, INV_LOG2));
    let r = fp_sub(x, fp_mul(fp_of(quotient), LOG2));
    let mut s = u32::try_from(quotient).unwrap_or(0);
    // Saturate s at 63 without a branch.
    s ^= (s ^ 63) & 0_u32.wrapping_sub((63_u32.wrapping_sub(s)) >> 31);
    let z = (fp_expm_p63(r, ccs).wrapping_shl(1).wrapping_sub(1))
        .checked_shr(s)
        .unwrap_or(0);
    let mut i: u32 = 64;
    let mut w: u32;
    loop {
        i = i.wrapping_sub(8);
        let random = u32::from(prng.next_u8());
        let threshold = u32::try_from((z >> i) & 0xFF).unwrap_or(0);
        w = random.wrapping_sub(threshold);
        if w != 0 || i == 0 {
            break;
        }
    }
    w >> 31 != 0
}

/// Samples an integer from a discrete Gaussian centered on `mu` with
/// standard deviation `1/isigma`.
pub fn sample(context: &mut SamplerContext, mu: Fp, isigma: Fp) -> i32 {
    let center = fp_floor(mu);
    let fraction = fp_sub(mu, fp_of(center));
    let dss = fp_half(fp_sqr(isigma));
    let ccs = fp_mul(isigma, context.sigma_min);
    loop {
        let z0 = gaussian0_sampler(&mut context.prng);
        let bit = i32::from(context.prng.next_u8() & 1);
        let signed = bit.wrapping_add(bit.wrapping_shl(1).wrapping_sub(1).wrapping_mul(z0));
        let delta = fp_sub(fp_of(i64::from(signed)), fraction);
        let mut x = fp_mul(fp_sqr(delta), dss);
        let z0_squared = i64::from(z0).wrapping_mul(i64::from(z0));
        x = fp_sub(x, fp_mul(fp_of(z0_squared), INV_2SQRSIGMA0));
        if ber_exp(&mut context.prng, x, ccs) {
            return i32::try_from(center.wrapping_add(i64::from(signed))).unwrap_or(0);
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::arithmetic_side_effects,
        clippy::as_conversions,
        clippy::indexing_slicing,
        clippy::unreachable
    )]

    use super::*;
    use pqcore_hash::Shake256;

    fn context(seed: &[u8], logn: u32) -> SamplerContext {
        let mut shake = Shake256::new().unwrap_or_else(|_| unreachable!());
        let _ = shake.update(seed);
        let mut reader = shake.finalize().unwrap_or_else(|_| unreachable!());
        SamplerContext::new(&mut reader, logn).unwrap_or_else(|_| unreachable!())
    }

    #[test]
    fn gaussian0_stays_within_table_range() {
        let mut sampler = context(b"gaussian0", 9);
        for _ in 0..256 {
            let value = gaussian0_sampler(&mut sampler.prng);
            assert!((0..=17).contains(&value));
        }
    }

    #[test]
    fn sampler_is_centered_on_mu() {
        let mut sampler = context(b"sampler", 9);
        let mu = fp_of(0);
        let isigma = crate::fp::fp_div(crate::fp::ONE, fp_of(1));
        let mut sum: i64 = 0;
        let rounds = 64;
        for _ in 0..rounds {
            sum = sum.wrapping_add(i64::from(sample(&mut sampler, mu, isigma)));
        }
        // Mean of 64 samples of a sigma=1 Gaussian: within +/- 1.
        assert!(sum.abs() <= 64);
    }

    #[test]
    fn deterministic_for_a_fixed_seed() {
        let mut first = context(b"determinism", 9);
        let mut second = context(b"determinism", 9);
        for _ in 0..32 {
            assert_eq!(
                sample(&mut first, fp_of(3), fp_of(1)),
                sample(&mut second, fp_of(3), fp_of(1))
            );
        }
    }
}
