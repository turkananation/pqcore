//! HQC arithmetic accelerator boundary.
//!
//! This module mirrors the NTT hardware seam for the HQC kernel:
//! [`HqcOperation`] names the offloaded operations, [`HqcAccelerator`] is the
//! datapath contract, [`HwHqcKernel`] adapts an accelerator to
//! [`pqcore_hqc::HqcKernel`], and [`SoftwareHqcAccelerator`] is the
//! bit-identical software reference used for differential tests.
//!
//! Only [`KernelRepresentation::Plain`] is supported. The masked
//! representation is the reserved seam for PQC-HW-008 and is always rejected.
//! No real hardware, speedup, or side-channel resistance is claimed.

use pqcore_hqc::{Hqc256, HqcKernel, HqcParams, PortableHqcKernel};
use pqcore_types::error::{Error, Result};

use crate::KernelRepresentation;

/// Largest number of 64-bit words over all HQC parameter sets.
const MAX_WORDS: usize = Hqc256::N.div_ceil(64);
/// Largest encoded HQC vector in bytes.
const MAX_VEC_BYTES: usize = Hqc256::N.div_ceil(8);
/// Largest shortened Reed-Solomon length.
const MAX_N1: usize = Hqc256::N1;
/// Largest Reed-Solomon parity length.
const MAX_PARITY: usize = 58;
/// Largest duplicated Reed-Muller block in bytes.
const MAX_N2_BYTES: usize = Hqc256::N2_BYTES;
/// Length of one Reed-Muller expanded codeword.
const RM_BITS: usize = 128;

const DETAIL_REPRESENTATION: u32 = 0x0B04;
const DETAIL_LENGTH: u32 = 0x0B05;

fn length_error() -> Error {
    Error::invalid_length(DETAIL_LENGTH)
}

/// HQC kernel operation requested from an accelerator.
///
/// `values` is the working buffer and `operand` the second input. The layout
/// per variant is documented on [`HqcAccelerator::execute`].
#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HqcOperation {
    /// Multiplies two `n`-bit polynomials modulo `X^n - 1`.
    Multiply {
        /// Ambient length in bits.
        n: usize,
    },
    /// Multiplies two `n`-bit polynomials and keeps `bits` bits.
    MultiplyTruncate {
        /// Ambient length in bits.
        n: usize,
        /// Number of low bits kept.
        bits: usize,
    },
    /// XORs `operand` into `values`.
    XorAssign,
    /// Rotates the `n`-bit vector in `values` left by `amount` bits.
    Rotate {
        /// Ambient length in bits.
        n: usize,
        /// Rotation amount in bits.
        amount: usize,
    },
    /// 128-point Hadamard transform over 128 packed signed 32-bit values.
    Hadamard,
    /// Duplicated Reed-Muller expand-and-sum over `bytes` input bytes.
    RmExpandSum {
        /// Input length in bytes.
        bytes: usize,
    },
    /// Reed-Solomon syndromes of an `n1`-byte word with capacity `t1`.
    RsSyndromes {
        /// Shortened Reed-Solomon length.
        n1: usize,
        /// Error-correction capacity.
        t1: usize,
    },
}

/// Datapath accelerator that executes one HQC kernel operation.
///
/// `values` and `operand` are little-endian packed 64-bit words:
///
/// - [`HqcOperation::Multiply`] and [`HqcOperation::MultiplyTruncate`]:
///   `values` holds the first factor (`ceil(n / 64)` words) and receives the
///   product; `operand` holds the second factor.
/// - [`HqcOperation::XorAssign`]: `values` is XORed with `operand`.
/// - [`HqcOperation::Rotate`]: `values` holds the input and receives the
///   rotation; `operand` is ignored.
/// - [`HqcOperation::Hadamard`]: `values` holds 128 words, each a signed
///   32-bit value in its low half.
/// - [`HqcOperation::RmExpandSum`]: the first `ceil(bytes / 8)` words of
///   `values` hold the input; on return the first 128 words hold the sums.
/// - [`HqcOperation::RsSyndromes`]: the first `ceil(n1 / 8)` words of
///   `values` hold the received word; on return the first
///   `ceil(2 * t1 / 8)` words hold the syndromes.
pub trait HqcAccelerator {
    /// Executes `operation` over `values`.
    ///
    /// # Errors
    ///
    /// Returns a typed error for unsupported representations, wrong lengths,
    /// or datapath failures.
    fn execute(
        &self,
        operation: HqcOperation,
        representation: KernelRepresentation,
        values: &mut [u64],
        operand: &[u64],
    ) -> Result<()>;
}

/// Bit-identical software accelerator backed by the portable HQC kernel.
#[derive(Clone, Copy, Debug, Default)]
pub struct SoftwareHqcAccelerator {
    kernel: PortableHqcKernel,
}

impl SoftwareHqcAccelerator {
    /// Creates the software accelerator.
    pub const fn new() -> Self {
        Self {
            kernel: PortableHqcKernel::new(),
        }
    }

    /// Executes a polynomial multiplication.
    fn multiply(
        &self,
        n: usize,
        values: &mut [u64],
        operand: &[u64],
        truncated: Option<usize>,
    ) -> Result<()> {
        let bytes = n.div_ceil(8);
        if values.len() != n.div_ceil(64) || operand.len() != values.len() {
            return Err(length_error());
        }
        let mut left = [0_u8; MAX_VEC_BYTES];
        let mut right = [0_u8; MAX_VEC_BYTES];
        let mut product = [0_u8; MAX_VEC_BYTES];
        unpack(values, left.get_mut(..bytes).ok_or_else(length_error)?)?;
        unpack(operand, right.get_mut(..bytes).ok_or_else(length_error)?)?;
        let left_slice = left.get(..bytes).ok_or_else(length_error)?;
        let right_slice = right.get(..bytes).ok_or_else(length_error)?;
        let product_slice = product.get_mut(..bytes).ok_or_else(length_error)?;
        match truncated {
            Some(bits) => {
                self.kernel
                    .mul_truncate(n, product_slice, left_slice, right_slice, bits)?
            }
            None => self.kernel.mul(n, product_slice, left_slice, right_slice)?,
        }
        pack(product_slice, values)
    }

    /// Executes an in-place XOR.
    ///
    /// Word-wise XOR is exactly byte-wise XOR of the packed little-endian
    /// encodings, including any padding bits.
    fn xor(&self, values: &mut [u64], operand: &[u64]) -> Result<()> {
        if values.len() != operand.len() {
            return Err(length_error());
        }
        for (slot, other) in values.iter_mut().zip(operand.iter()) {
            *slot ^= *other;
        }
        Ok(())
    }

    /// Executes a cyclic rotation.
    fn rotate(&self, n: usize, values: &mut [u64], amount: usize) -> Result<()> {
        let bytes = n.div_ceil(8);
        if values.len() != n.div_ceil(64) {
            return Err(length_error());
        }
        let mut input = [0_u8; MAX_VEC_BYTES];
        let mut output = [0_u8; MAX_VEC_BYTES];
        unpack(values, input.get_mut(..bytes).ok_or_else(length_error)?)?;
        self.kernel.rotate(
            n,
            output.get_mut(..bytes).ok_or_else(length_error)?,
            input.get(..bytes).ok_or_else(length_error)?,
            amount,
        )?;
        pack(output.get(..bytes).ok_or_else(length_error)?, values)
    }

    /// Executes the Hadamard transform.
    fn hadamard(&self, values: &mut [u64]) -> Result<()> {
        if values.len() != RM_BITS {
            return Err(length_error());
        }
        let mut field = [0_i32; RM_BITS];
        for (slot, word) in field.iter_mut().zip(values.iter()) {
            *slot = from_word(*word);
        }
        self.kernel.hadamard(&mut field)?;
        for (word, value) in values.iter_mut().zip(field.iter()) {
            *word = to_word(*value);
        }
        Ok(())
    }

    /// Executes expand-and-sum over `bytes` input bytes.
    fn expand_sum(&self, bytes: usize, values: &mut [u64]) -> Result<()> {
        if bytes > MAX_N2_BYTES || values.len() < RM_BITS {
            return Err(length_error());
        }
        let input_words = bytes.div_ceil(8);
        let mut word = [0_u8; MAX_N2_BYTES];
        unpack(
            values.get(..input_words).ok_or_else(length_error)?,
            word.get_mut(..bytes).ok_or_else(length_error)?,
        )?;
        let mut sums = [0_i32; RM_BITS];
        self.kernel
            .rm_expand_sum(word.get(..bytes).ok_or_else(length_error)?, &mut sums)?;
        for (slot, value) in values.iter_mut().take(RM_BITS).zip(sums.iter()) {
            *slot = to_word(*value);
        }
        Ok(())
    }

    /// Executes Reed-Solomon syndrome computation.
    fn syndromes(&self, n1: usize, t1: usize, values: &mut [u64]) -> Result<()> {
        let syndrome_length = t1.checked_mul(2).ok_or_else(length_error)?;
        let input_words = n1.div_ceil(8);
        let syndrome_words = syndrome_length.div_ceil(8);
        if n1 > MAX_N1
            || syndrome_length > MAX_PARITY
            || values.len() < input_words.max(syndrome_words)
        {
            return Err(length_error());
        }
        let mut received = [0_u8; MAX_N1];
        unpack(
            values.get(..input_words).ok_or_else(length_error)?,
            received.get_mut(..n1).ok_or_else(length_error)?,
        )?;
        let mut syndromes = [0_u8; MAX_PARITY];
        self.kernel.rs_syndromes(
            received.get(..n1).ok_or_else(length_error)?,
            syndromes
                .get_mut(..syndrome_length)
                .ok_or_else(length_error)?,
            t1,
        )?;
        pack(
            syndromes.get(..syndrome_length).ok_or_else(length_error)?,
            values.get_mut(..syndrome_words).ok_or_else(length_error)?,
        )
    }
}

impl HqcAccelerator for SoftwareHqcAccelerator {
    fn execute(
        &self,
        operation: HqcOperation,
        representation: KernelRepresentation,
        values: &mut [u64],
        operand: &[u64],
    ) -> Result<()> {
        if representation != KernelRepresentation::Plain {
            return Err(Error::unsupported(DETAIL_REPRESENTATION));
        }
        match operation {
            HqcOperation::Multiply { n } => self.multiply(n, values, operand, None),
            HqcOperation::MultiplyTruncate { n, bits } => {
                self.multiply(n, values, operand, Some(bits))
            }
            HqcOperation::XorAssign => self.xor(values, operand),
            HqcOperation::Rotate { n, amount } => self.rotate(n, values, amount),
            HqcOperation::Hadamard => self.hadamard(values),
            HqcOperation::RmExpandSum { bytes } => self.expand_sum(bytes, values),
            HqcOperation::RsSyndromes { n1, t1 } => self.syndromes(n1, t1, values),
        }
    }
}

/// Hardware-backed HQC kernel for accelerator `A`.
#[derive(Clone)]
pub struct HwHqcKernel<A: HqcAccelerator> {
    accelerator: A,
}

impl<A: HqcAccelerator> HwHqcKernel<A> {
    /// Creates the backend.
    pub const fn new(accelerator: A) -> Self {
        Self { accelerator }
    }

    /// Returns the accelerator.
    pub const fn accelerator(&self) -> &A {
        &self.accelerator
    }

    /// Returns the accelerator mutably.
    pub fn accelerator_mut(&mut self) -> &mut A {
        &mut self.accelerator
    }
}

impl<A: HqcAccelerator> HqcKernel for HwHqcKernel<A> {
    fn mul(&self, n: usize, out: &mut [u8], left: &[u8], right: &[u8]) -> Result<()> {
        self.multiply(n, out, left, right, None)
    }

    fn mul_truncate(
        &self,
        n: usize,
        out: &mut [u8],
        left: &[u8],
        right: &[u8],
        bits: usize,
    ) -> Result<()> {
        self.multiply(n, out, left, right, Some(bits))
    }

    fn xor_assign(&self, target: &mut [u8], other: &[u8]) -> Result<()> {
        if target.len() != other.len() {
            return Err(length_error());
        }
        let words = target.len().div_ceil(8);
        let mut values = [0_u64; MAX_WORDS];
        let mut operand = [0_u64; MAX_WORDS];
        pack(target, values.get_mut(..words).ok_or_else(length_error)?)?;
        pack(other, operand.get_mut(..words).ok_or_else(length_error)?)?;
        self.accelerator.execute(
            HqcOperation::XorAssign,
            KernelRepresentation::Plain,
            values.get_mut(..words).ok_or_else(length_error)?,
            operand.get(..words).ok_or_else(length_error)?,
        )?;
        unpack(values.get(..words).ok_or_else(length_error)?, target)
    }

    fn rotate(&self, n: usize, out: &mut [u8], input: &[u8], amount: usize) -> Result<()> {
        if out.len() != n.div_ceil(8) || input.len() != n.div_ceil(8) {
            return Err(length_error());
        }
        let words = n.div_ceil(64);
        let mut values = [0_u64; MAX_WORDS];
        pack(input, values.get_mut(..words).ok_or_else(length_error)?)?;
        self.accelerator.execute(
            HqcOperation::Rotate { n, amount },
            KernelRepresentation::Plain,
            values.get_mut(..words).ok_or_else(length_error)?,
            &[],
        )?;
        unpack(values.get(..words).ok_or_else(length_error)?, out)
    }

    fn hadamard(&self, values: &mut [i32; 128]) -> Result<()> {
        let mut words = [0_u64; RM_BITS];
        for (word, value) in words.iter_mut().zip(values.iter()) {
            *word = to_word(*value);
        }
        self.accelerator.execute(
            HqcOperation::Hadamard,
            KernelRepresentation::Plain,
            &mut words,
            &[],
        )?;
        for (value, word) in values.iter_mut().zip(words.iter()) {
            *value = from_word(*word);
        }
        Ok(())
    }

    fn rm_expand_sum(&self, word: &[u8], sums: &mut [i32; 128]) -> Result<()> {
        let input_words = word.len().div_ceil(8);
        let mut values = [0_u64; RM_BITS];
        pack(
            word,
            values.get_mut(..input_words).ok_or_else(length_error)?,
        )?;
        self.accelerator.execute(
            HqcOperation::RmExpandSum { bytes: word.len() },
            KernelRepresentation::Plain,
            &mut values,
            &[],
        )?;
        for (sum, value) in sums.iter_mut().zip(values.iter()) {
            *sum = from_word(*value);
        }
        Ok(())
    }

    fn rs_syndromes(&self, received: &[u8], syndromes: &mut [u8], t1: usize) -> Result<()> {
        let syndrome_length = t1.checked_mul(2).ok_or_else(length_error)?;
        if syndromes.len() != syndrome_length {
            return Err(length_error());
        }
        let input_words = received.len().div_ceil(8);
        let output_words = syndrome_length.div_ceil(8);
        let words = input_words.max(output_words);
        let mut values = [0_u64; MAX_WORDS];
        pack(
            received,
            values.get_mut(..input_words).ok_or_else(length_error)?,
        )?;
        self.accelerator.execute(
            HqcOperation::RsSyndromes {
                n1: received.len(),
                t1,
            },
            KernelRepresentation::Plain,
            values.get_mut(..words).ok_or_else(length_error)?,
            &[],
        )?;
        unpack(
            values.get(..output_words).ok_or_else(length_error)?,
            syndromes,
        )
    }
}

impl<A: HqcAccelerator> HwHqcKernel<A> {
    /// Runs one multiplication through the accelerator.
    fn multiply(
        &self,
        n: usize,
        out: &mut [u8],
        left: &[u8],
        right: &[u8],
        bits: Option<usize>,
    ) -> Result<()> {
        let words = n.div_ceil(64);
        if out.len() != n.div_ceil(8) || left.len() != out.len() || right.len() != out.len() {
            return Err(length_error());
        }
        let mut values = [0_u64; MAX_WORDS];
        let mut operand = [0_u64; MAX_WORDS];
        pack(left, values.get_mut(..words).ok_or_else(length_error)?)?;
        pack(right, operand.get_mut(..words).ok_or_else(length_error)?)?;
        let operation = match bits {
            Some(bits) => HqcOperation::MultiplyTruncate { n, bits },
            None => HqcOperation::Multiply { n },
        };
        self.accelerator.execute(
            operation,
            KernelRepresentation::Plain,
            values.get_mut(..words).ok_or_else(length_error)?,
            operand.get(..words).ok_or_else(length_error)?,
        )?;
        unpack(values.get(..words).ok_or_else(length_error)?, out)
    }
}

/// Packs little-endian bytes into words.
fn pack(bytes: &[u8], words: &mut [u64]) -> Result<()> {
    if words.len() != bytes.len().div_ceil(8) {
        return Err(length_error());
    }
    for (index, word) in words.iter_mut().enumerate() {
        let mut value = 0_u64;
        for offset in 0..8_usize {
            let byte = bytes
                .get(index.wrapping_mul(8).wrapping_add(offset))
                .copied()
                .unwrap_or(0);
            value |= u64::from(byte) << offset.wrapping_mul(8);
        }
        *word = value;
    }
    Ok(())
}

/// Unpacks words into little-endian bytes.
fn unpack(words: &[u64], bytes: &mut [u8]) -> Result<()> {
    if words.len() != bytes.len().div_ceil(8) {
        return Err(length_error());
    }
    for (index, word) in words.iter().enumerate() {
        for offset in 0..8_usize {
            let shift = u32::try_from(offset.wrapping_mul(8)).unwrap_or(0);
            // Infallible branchless narrowing: the low byte of a shift.
            let byte = word.wrapping_shr(shift).to_le_bytes()[0];
            if let Some(slot) = bytes.get_mut(index.wrapping_mul(8).wrapping_add(offset)) {
                *slot = byte;
            }
        }
    }
    Ok(())
}

/// Packs a value into the low 32 bits of a word.
fn to_word(value: i32) -> u64 {
    u64::from(u32::from_ne_bytes(value.to_ne_bytes()))
}

/// Reads a signed 32-bit value from the low bits of a word.
fn from_word(word: u64) -> i32 {
    let [first, second, third, fourth, _, _, _, _] = word.to_ne_bytes();
    let low = u32::from_ne_bytes([first, second, third, fourth]);
    i32::from_ne_bytes(low.to_ne_bytes())
}
