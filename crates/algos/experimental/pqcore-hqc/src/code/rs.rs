//! Shortened Reed-Solomon encoding and deterministic best-effort decoding.

use pqcore_ct::eq_mask_u8;
use pqcore_secret::zeroize_volatile;
use pqcore_types::{Error, Result};

use crate::gf256;
use crate::kernel::HqcKernel;
use crate::params::{MAX_K_BYTES, MAX_PARITY, MAX_T1, Shape};

const DETAIL_LENGTH: u32 = 0x0F01;

fn length_error() -> Error {
    Error::invalid_length(DETAIL_LENGTH)
}

/// Evaluates a polynomial (lowest coefficient first) up to `degree` at `point`.
fn evaluate(polynomial: &[u8], degree: usize, point: u8) -> u8 {
    let mut evaluation = polynomial.first().copied().unwrap_or(0);
    let mut power = point;
    for coefficient in polynomial.iter().skip(1).take(degree) {
        evaluation ^= gf256::mul(*coefficient, power);
        power = gf256::mul(power, point);
    }
    evaluation
}

/// Reed-Solomon parity register, zeroized on drop.
pub(crate) struct Parity(pub(crate) [u8; MAX_PARITY]);

impl Parity {
    pub(crate) fn new() -> Self {
        Self([0; MAX_PARITY])
    }
    pub(crate) fn zeroize(&mut self) {
        zeroize_volatile(&mut self.0);
    }
}

impl Drop for Parity {
    fn drop(&mut self) {
        self.zeroize();
    }
}

/// Systematic shortened Reed-Solomon encoding with an LFSR.
#[cfg(test)]
pub(crate) fn encode(shape: Shape, codeword: &mut [u8], message: &[u8]) -> Result<()> {
    let mut register = Parity::new();
    let r = encode_with_work(shape, codeword, message, &mut register);
    register.zeroize();
    r
}

/// Systematic shortened Reed-Solomon encoding with a caller-owned parity register.
pub(crate) fn encode_with_work(
    shape: Shape,
    codeword: &mut [u8],
    message: &[u8],
    register: &mut Parity,
) -> Result<()> {
    register.zeroize();
    if codeword.len() != shape.n1 || message.len() != shape.k1 {
        return Err(length_error());
    }
    for index in 0..shape.k1 {
        let position = shape.k1.wrapping_sub(1).wrapping_sub(index);
        let message_byte = message.get(position).copied().ok_or_else(length_error)?;
        let last = register
            .0
            .get(shape.parity.wrapping_sub(1))
            .copied()
            .ok_or_else(length_error)?;
        let feedback = message_byte ^ last;
        for offset in (1..shape.parity).rev() {
            let (low, high) = register.0.split_at_mut(offset);
            let prior = low.get(offset.wrapping_sub(1)).copied().unwrap_or(0);
            let coefficient = shape.rs_generator.get(offset).copied().unwrap_or(0);
            let slot = high.first_mut().ok_or_else(length_error)?;
            *slot = prior ^ gf256::mul(feedback, coefficient);
        }
        let first_coefficient = shape.rs_generator.first().copied().unwrap_or(0);
        let first = register.0.first_mut().ok_or_else(length_error)?;
        *first = gf256::mul(feedback, first_coefficient);
    }
    for (slot, value) in codeword
        .iter_mut()
        .take(shape.parity)
        .zip(register.0.iter())
    {
        *slot = *value;
    }
    for (slot, value) in codeword
        .iter_mut()
        .skip(shape.parity)
        .take(shape.k1)
        .zip(message.iter())
    {
        *slot = *value;
    }
    Ok(())
}

/// Copies `source` into the start of `target`.
fn copy_prefix(target: &mut [u16], source: &[u16]) {
    for (slot, value) in target.iter_mut().zip(source.iter()) {
        *slot = *value;
    }
}

/// Constant-time Berlekamp-Massey error-locator state.
struct Locator {
    work: [u16; MAX_T1 + 1],
    saved: [u16; MAX_T1 + 1],
    shifted: [u16; MAX_T1 + 1],
    degree: u16,
    shifted_degree: u16,
    rho: u16,
    rho_discrepancy: u16,
    discrepancy: u16,
}

impl Locator {
    /// Initializes the state from the syndromes.
    fn new(syndromes: &[u8]) -> Self {
        let mut shifted = [0_u16; MAX_T1 + 1];
        if let Some(slot) = shifted.get_mut(1) {
            *slot = 1;
        }
        let mut work = [0_u16; MAX_T1 + 1];
        if let Some(slot) = work.first_mut() {
            *slot = 1;
        }
        Self {
            work,
            saved: [0; MAX_T1 + 1],
            shifted,
            degree: 0,
            shifted_degree: 0,
            rho: u16::MAX,
            rho_discrepancy: 1,
            discrepancy: u16::from(syndromes.first().copied().unwrap_or(0)),
        }
    }

    /// Runs one Berlekamp-Massey round.
    fn step(&mut self, round: usize, t1: usize) -> Result<()> {
        let round16 = u16::try_from(round).unwrap_or(0);
        let nonzero = 0_u16.wrapping_sub(self.discrepancy);
        let nonzero_mask = 0_u16.wrapping_sub(nonzero >> 15);
        copy_prefix(&mut self.saved, &self.work);
        let saved_degree = self.degree;
        let factor = gf256::mul(
            u8::try_from(self.discrepancy).unwrap_or(0),
            gf256::inverse(u8::try_from(self.rho_discrepancy).unwrap_or(0)),
        );
        let limit = round.wrapping_add(1).min(t1);
        for index in 1..=limit {
            let value = self.shifted.get(index).copied().unwrap_or(0);
            let slot = self.work.get_mut(index).ok_or_else(length_error)?;
            *slot ^= u16::from(gf256::mul(factor, u8::try_from(value).unwrap_or(0)));
        }
        let crossed = round16
            .wrapping_sub(self.rho)
            .wrapping_add(self.shifted_degree);
        let diff = saved_degree.wrapping_sub(crossed);
        let promote = nonzero_mask & 0_u16.wrapping_sub(diff >> 15);
        self.promote(promote, crossed, saved_degree, round16, t1)
    }

    /// Applies the masked promotion of the auxiliary polynomial.
    fn promote(
        &mut self,
        promote: u16,
        crossed: u16,
        saved_degree: u16,
        round16: u16,
        t1: usize,
    ) -> Result<()> {
        self.degree ^= promote & (crossed ^ self.degree);
        for index in (1..=t1).rev() {
            let before = self
                .shifted
                .get(index.wrapping_sub(1))
                .copied()
                .unwrap_or(0);
            let candidate = self.saved.get(index.wrapping_sub(1)).copied().unwrap_or(0);
            let slot = self.shifted.get_mut(index).ok_or_else(length_error)?;
            *slot = (promote & candidate) ^ (!promote & before);
        }
        self.shifted_degree ^= promote & (saved_degree ^ self.shifted_degree);
        self.rho ^= promote & (round16 ^ self.rho);
        self.rho_discrepancy ^= promote & (self.discrepancy ^ self.rho_discrepancy);
        Ok(())
    }

    /// Recomputes the discrepancy from the updated locator and the syndromes.
    fn update_discrepancy(&mut self, round: usize, syndromes: &[u8], t1: usize) -> Result<()> {
        let next = round.wrapping_add(1);
        let mut discrepancy = u16::from(syndromes.get(next).copied().unwrap_or(0));
        let limit = next.min(t1);
        for index in 1..=limit {
            let coefficient = self.work.get(index).copied().unwrap_or(0);
            let syndrome = syndromes
                .get(next.wrapping_sub(index))
                .copied()
                .unwrap_or(0);
            discrepancy ^= u16::from(gf256::mul(u8::try_from(coefficient).unwrap_or(0), syndrome));
        }
        self.discrepancy = discrepancy;
        Ok(())
    }
}

/// Constant-time Berlekamp-Massey error-locator computation.
fn error_locator(sigma: &mut [u8], syndromes: &[u8], t1: usize) -> Result<()> {
    let mut locator = Locator::new(syndromes);
    let rounds = t1.checked_mul(2).ok_or_else(length_error)?;
    for round in 0..rounds {
        locator.step(round, t1)?;
        if round.wrapping_add(1) < rounds {
            locator.update_discrepancy(round, syndromes, t1)?;
        }
    }
    for (slot, value) in sigma.iter_mut().zip(locator.work.iter()) {
        *slot = u8::try_from(*value).unwrap_or(0);
    }
    Ok(())
}

/// Marks message positions whose evaluation point is a root of `sigma`.
fn error_positions(shape: Shape, positions: &mut [u8], sigma: &[u8]) -> Result<()> {
    if positions.len() != shape.k1 || sigma.len() < shape.t1.wrapping_add(1) {
        return Err(length_error());
    }
    for index in 0..shape.k1 {
        let position = shape.n1.wrapping_sub(shape.k1).wrapping_add(index);
        let reduced = u32::try_from(position % 255).unwrap_or(0);
        let point = gf256::alpha_pow(255_u32.wrapping_sub(reduced) % 255);
        let value = evaluate(sigma, shape.t1, point);
        let slot = positions.get_mut(index).ok_or_else(length_error)?;
        *slot = eq_mask_u8(value, 0) & 1;
    }
    Ok(())
}

/// Reed-Solomon decoding workspace, zeroized on drop.
pub(crate) struct DecodeWork {
    syndromes: [u8; MAX_PARITY],
    sigma: [u8; MAX_T1 + 1],
    positions: [u8; MAX_K_BYTES],
    evaluator: [u8; MAX_T1 + 1],
    odd: [u8; MAX_T1 + 1],
}

impl DecodeWork {
    /// Creates the zeroed workspace.
    pub(crate) fn new() -> Self {
        Self {
            syndromes: [0; MAX_PARITY],
            sigma: [0; MAX_T1 + 1],
            positions: [0; MAX_K_BYTES],
            evaluator: [0; MAX_T1 + 1],
            odd: [0; MAX_T1 + 1],
        }
    }
    /// Volatile-zeroizes all fields.
    pub(crate) fn zeroize(&mut self) {
        zeroize_volatile(&mut self.syndromes);
        zeroize_volatile(&mut self.sigma);
        zeroize_volatile(&mut self.positions);
        zeroize_volatile(&mut self.evaluator);
        zeroize_volatile(&mut self.odd);
    }
}

impl Drop for DecodeWork {
    fn drop(&mut self) {
        self.zeroize();
    }
}

/// Combined RS workspace (parity + decode scratch) for caller-owned allocation.
pub(crate) struct RsWork {
    pub(crate) parity: Parity,
    pub(crate) decode: DecodeWork,
}

impl RsWork {
    pub(crate) fn new() -> Self {
        Self {
            parity: Parity::new(),
            decode: DecodeWork::new(),
        }
    }
    pub(crate) fn zeroize(&mut self) {
        self.parity.zeroize();
        self.decode.zeroize();
    }
}

/// Computes the error values and corrects the message part of the codeword.
fn correct_errors(
    shape: Shape,
    message: &mut [u8],
    codeword: &[u8],
    work: &mut DecodeWork,
) -> Result<()> {
    if let Some(slot) = work.evaluator.first_mut() {
        *slot = 1;
    }
    for index in 0..shape.t1 {
        let next = index.wrapping_add(1);
        let mut value = work.syndromes.get(index).copied().unwrap_or(0);
        for inner in 0..index {
            let left = work.sigma.get(inner.wrapping_add(1)).copied().unwrap_or(0);
            let right = work
                .syndromes
                .get(index.wrapping_sub(1).wrapping_sub(inner))
                .copied()
                .unwrap_or(0);
            value ^= gf256::mul(left, right);
        }
        value ^= work.sigma.get(next).copied().unwrap_or(0);
        let slot = work.evaluator.get_mut(next).ok_or_else(length_error)?;
        *slot = value;
    }
    for index in (1..=shape.t1).step_by(2) {
        let value = work.sigma.get(index).copied().unwrap_or(0);
        let slot = work.odd.get_mut(index).ok_or_else(length_error)?;
        *slot = value;
    }
    for index in 0..shape.k1 {
        let position = shape.n1.wrapping_sub(shape.k1).wrapping_add(index);
        let reduced = u32::try_from(position.checked_rem(255).unwrap_or(0)).unwrap_or(0);
        let point = gf256::alpha_pow(255_u32.wrapping_sub(reduced).checked_rem(255).unwrap_or(0));
        let numerator = evaluate(&work.evaluator, shape.t1, point);
        let denominator = gf256::inverse(evaluate(&work.odd, shape.t1, point));
        let magnitude = gf256::mul(numerator, denominator);
        let flagged = work.positions.get(index).copied().unwrap_or(0);
        let valid = eq_mask_u8(flagged, 1);
        let source = codeword
            .get(shape.n1.wrapping_sub(shape.k1).wrapping_add(index))
            .copied()
            .unwrap_or(0);
        let slot = message.get_mut(index).ok_or_else(length_error)?;
        *slot = source ^ (magnitude & valid);
    }
    Ok(())
}

/// Decodes a shortened Reed-Solomon word.
///
/// Decoding is deterministic and best effort: it never signals a failure and
/// returns the corrected message part. Every loop has a fixed bound.
#[cfg(test)]
pub(crate) fn decode<K: HqcKernel>(
    kernel: &K,
    shape: Shape,
    message: &mut [u8],
    received: &[u8],
) -> Result<()> {
    let mut work = DecodeWork::new();
    let r = decode_with_work(kernel, shape, message, received, &mut work);
    work.zeroize();
    r
}

/// Decodes a shortened Reed-Solomon word using caller-owned scratch.
pub(crate) fn decode_with_work<K: HqcKernel>(
    kernel: &K,
    shape: Shape,
    message: &mut [u8],
    received: &[u8],
    work: &mut DecodeWork,
) -> Result<()> {
    work.zeroize();
    if received.len() != shape.n1 || message.len() != shape.k1 {
        work.zeroize();
        return Err(length_error());
    }
    let syndrome_length = shape.t1.checked_mul(2).ok_or_else(length_error)?;
    let target = work
        .syndromes
        .get_mut(..syndrome_length)
        .ok_or_else(length_error)?;
    kernel.rs_syndromes(received, target, shape.t1)?;
    error_locator(&mut work.sigma, &work.syndromes, shape.t1)?;
    let position_target = work
        .positions
        .get_mut(..shape.k1)
        .ok_or_else(length_error)?;
    error_positions(shape, position_target, &work.sigma)?;
    correct_errors(shape, message, received, work)
}

#[cfg(test)]
mod tests {
    use super::{decode, encode};
    use crate::kernel::PortableHqcKernel;
    use crate::params::{SHAPE_128, Shape};
    use pqcore_types::Result;

    struct Lcg(u64);

    impl Lcg {
        fn byte(&mut self) -> u8 {
            self.0 = self
                .0
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            u8::try_from((self.0 >> 33) & 0xFF).unwrap_or(0)
        }
    }

    fn exercise(shape: Shape, errors: usize) -> Result<()> {
        let kernel = PortableHqcKernel::new();
        let mut rng = Lcg(0x1234_5678_9ABC_DEF1);
        for _ in 0..32 {
            let mut message = [0_u8; 90];
            let message_slice = message.get_mut(..shape.k1).unwrap_or(&mut []);
            for byte in message_slice.iter_mut() {
                *byte = rng.byte();
            }
            let mut codeword = [0_u8; 90];
            let codeword_slice = codeword.get_mut(..shape.n1).unwrap_or(&mut []);
            encode(shape, codeword_slice, message_slice)?;
            for error in 0..errors {
                let position = usize::from(rng.byte())
                    .wrapping_mul(7)
                    .wrapping_add(error)
                    .checked_rem(shape.n1)
                    .unwrap_or(0);
                let magnitude = rng.byte() | 1;
                if let Some(byte) = codeword_slice.get_mut(position) {
                    *byte ^= magnitude;
                }
            }
            let mut recovered = [0_u8; 90];
            let recovered_slice = recovered.get_mut(..shape.k1).unwrap_or(&mut []);
            decode(&kernel, shape, recovered_slice, codeword_slice)?;
            assert_eq!(recovered_slice, message_slice, "{errors} errors");
        }
        Ok(())
    }

    #[test]
    fn rs_decodes_every_single_error() -> Result<()> {
        let kernel = PortableHqcKernel::new();
        let shape = SHAPE_128;
        let message = [0x5A_u8; 16];
        let mut codeword = [0_u8; 90];
        let codeword_slice = codeword.get_mut(..shape.n1).unwrap_or(&mut []);
        let mut recovered = [0_u8; 90];
        let recovered_slice = recovered.get_mut(..shape.k1).unwrap_or(&mut []);
        for position in 0..shape.n1 {
            for magnitude in [1_u16, 2, 3, 0x42, 0xFF] {
                encode(shape, codeword_slice, &message)?;
                let error = u8::try_from(magnitude).unwrap_or(0);
                if let Some(byte) = codeword_slice.get_mut(position) {
                    *byte ^= error;
                }
                decode(&kernel, shape, recovered_slice, codeword_slice)?;
                assert_eq!(
                    recovered_slice, &message,
                    "position {position} magnitude {magnitude}"
                );
            }
        }
        Ok(())
    }

    #[test]
    fn rs_decodes_up_to_t1_errors() -> Result<()> {
        for errors in 1..=SHAPE_128.t1 {
            exercise(SHAPE_128, errors)?;
        }
        Ok(())
    }

    #[test]
    fn rs_decodes_up_to_t1_errors_hqc3() -> Result<()> {
        exercise(crate::params::SHAPE_192, crate::params::SHAPE_192.t1)
    }

    #[test]
    fn rs_decodes_up_to_t1_errors_hqc5() -> Result<()> {
        exercise(crate::params::SHAPE_256, crate::params::SHAPE_256.t1)
    }
}
