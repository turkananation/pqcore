//! Concatenated Reed-Solomon and duplicated Reed-Muller code.

pub(crate) mod rm;
pub(crate) mod rs;

use pqcore_secret::zeroize_volatile;
use pqcore_types::Result;

use crate::kernel::HqcKernel;
use crate::params::{MAX_N1, Shape};

/// Intermediate Reed-Solomon symbol buffer, zeroized on drop.
struct Intermediate([u8; MAX_N1]);

impl Drop for Intermediate {
    fn drop(&mut self) {
        zeroize_volatile(&mut self.0);
    }
}

/// Encodes a message with the concatenated code.
pub(crate) fn encode(shape: Shape, codeword: &mut [u8], message: &[u8]) -> Result<()> {
    let mut intermediate = Intermediate([0; MAX_N1]);
    let symbols = intermediate
        .0
        .get_mut(..shape.n1)
        .ok_or_else(crate::poly::shape_error)?;
    rs::encode(shape, symbols, message)?;
    rm::duplicated_encode(shape, codeword, symbols)
}

/// Decodes a codeword with the concatenated code (best effort).
pub(crate) fn decode<K: HqcKernel>(
    kernel: &K,
    shape: Shape,
    message: &mut [u8],
    codeword: &[u8],
) -> Result<()> {
    let mut intermediate = Intermediate([0; MAX_N1]);
    let symbols = intermediate
        .0
        .get_mut(..shape.n1)
        .ok_or_else(crate::poly::shape_error)?;
    rm::duplicated_decode(kernel, shape, symbols, codeword)?;
    rs::decode(kernel, shape, message, symbols)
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
