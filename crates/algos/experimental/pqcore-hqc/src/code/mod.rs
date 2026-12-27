//! Concatenated Reed-Solomon and duplicated Reed-Muller code.

pub(crate) mod rm;
pub(crate) mod rs;

use pqcore_secret::zeroize_volatile;
use pqcore_types::Result;

use crate::kernel::HqcKernel;
use crate::params::{MAX_N1, Shape};

/// Intermediate Reed-Solomon symbol buffer, zeroized on drop.
pub(crate) struct Intermediate(pub(crate) [u8; MAX_N1]);

impl Intermediate {
    /// Creates a zeroed workspace.
    pub(crate) fn new() -> Self {
        Self([0; MAX_N1])
    }
    /// Volatile-zeroizes all scratch.
    pub(crate) fn zeroize(&mut self) {
        zeroize_volatile(&mut self.0);
    }
}

impl Drop for Intermediate {
    fn drop(&mut self) {
        self.zeroize();
    }
}

/// Caller-owned workspace for HQC concatenated code encode/decode.
pub struct CodeWork {
    pub(crate) intermediate: Intermediate,
    pub(crate) rs: rs::RsWork,
}

impl CodeWork {
    pub(crate) fn new() -> Self {
        Self {
            intermediate: Intermediate::new(),
            rs: rs::RsWork::new(),
        }
    }
    pub(crate) fn zeroize(&mut self) {
        self.intermediate.zeroize();
        self.rs.zeroize();
    }
}

/// Encodes a message with the concatenated code.
#[cfg(test)]
pub(crate) fn encode(shape: Shape, codeword: &mut [u8], message: &[u8]) -> Result<()> {
    let mut work = CodeWork::new();
    let r = encode_with_work(shape, codeword, message, &mut work);
    work.zeroize();
    r
}

/// Encodes a message with the concatenated code using caller-owned scratch.
pub(crate) fn encode_with_work(
    shape: Shape,
    codeword: &mut [u8],
    message: &[u8],
    work: &mut CodeWork,
) -> Result<()> {
    work.zeroize();
    let symbols = work
        .intermediate
        .0
        .get_mut(..shape.n1)
        .ok_or_else(crate::poly::shape_error)?;
    rs::encode_with_work(shape, symbols, message, &mut work.rs.parity)?;
    rm::duplicated_encode(shape, codeword, symbols)
}

/// Decodes a codeword with the concatenated code (best effort).
#[cfg(test)]
pub(crate) fn decode<K: HqcKernel>(
    kernel: &K,
    shape: Shape,
    message: &mut [u8],
    codeword: &[u8],
) -> Result<()> {
    let mut work = CodeWork::new();
    let r = decode_with_work(kernel, shape, message, codeword, &mut work);
    work.zeroize();
    r
}

/// Decodes a codeword with the concatenated code (best effort) using caller-owned scratch.
pub(crate) fn decode_with_work<K: HqcKernel>(
    kernel: &K,
    shape: Shape,
    message: &mut [u8],
    codeword: &[u8],
    work: &mut CodeWork,
) -> Result<()> {
    work.zeroize();
    let symbols = work
        .intermediate
        .0
        .get_mut(..shape.n1)
        .ok_or_else(crate::poly::shape_error)?;
    rm::duplicated_decode(kernel, shape, symbols, codeword)?;
    rs::decode_with_work(kernel, shape, message, symbols, &mut work.rs.decode)
}

#[cfg(test)]
mod tests {
    use super::{decode, encode};
    use crate::kernel::PortableHqcKernel;
    use crate::params::SHAPE_128;
    use pqcore_types::Result;

    fn roundtrip_with_flipped_bits(count: usize) -> Result<()> {
        let kernel = PortableHqcKernel::new();
        let shape = SHAPE_128;
        let message = [0x5A_u8; 16];
        let mut codeword = [0_u8; 2208];
        encode(shape, &mut codeword, &message)?;
        for index in 0..count {
            let position = index
                .wrapping_mul(97)
                .checked_rem(codeword.len())
                .unwrap_or(0);
            if let Some(byte) = codeword.get_mut(position) {
                *byte ^= 1 << (index % 8);
            }
        }
        let mut recovered = [0_u8; 16];
        decode(&kernel, shape, &mut recovered, &codeword)?;
        assert_eq!(message, recovered, "{count} flipped bits");
        Ok(())
    }

    #[test]
    fn concatenated_code_roundtrips_without_errors() -> Result<()> {
        roundtrip_with_flipped_bits(0)
    }

    #[test]
    fn concatenated_code_roundtrips_with_one_error() -> Result<()> {
        roundtrip_with_flipped_bits(1)
    }

    #[test]
    fn concatenated_code_roundtrips_with_ten_errors() -> Result<()> {
        roundtrip_with_flipped_bits(10)
    }
}
