//! SHA-256 and SHA-512 (FIPS 180-4).
//!
//! The message schedule uses a 16-word rolling window accessed through
//! `get`/`get_mut`, so there is no indexing and no unchecked length
//! arithmetic. All word arithmetic is explicitly wrapping.

use pqcore_secret::{zeroize_volatile, zeroize_volatile_u32, zeroize_volatile_u64};
use pqcore_types::error::{Error, Result};
use pqcore_types::traits::Hash;

const SHA256_BLOCK: usize = 64;
const SHA256_OUTPUT: usize = 32;
const SHA512_BLOCK: usize = 128;
const SHA512_OUTPUT: usize = 64;
const DETAIL_LENGTH: u32 = 0x0301;
const DETAIL_STATE: u32 = 0x0302;

/// SHA-256 round constants (FIPS 180-4).
pub const K256: [u32; 64] = [
    0x428A2F98, 0x71374491, 0xB5C0FBCF, 0xE9B5DBA5, 0x3956C25B, 0x59F111F1, 0x923F82A4, 0xAB1C5ED5,
    0xD807AA98, 0x12835B01, 0x243185BE, 0x550C7DC3, 0x72BE5D74, 0x80DEB1FE, 0x9BDC06A7, 0xC19BF174,
    0xE49B69C1, 0xEFBE4786, 0x0FC19DC6, 0x240CA1CC, 0x2DE92C6F, 0x4A7484AA, 0x5CB0A9DC, 0x76F988DA,
    0x983E5152, 0xA831C66D, 0xB00327C8, 0xBF597FC7, 0xC6E00BF3, 0xD5A79147, 0x06CA6351, 0x14292967,
    0x27B70A85, 0x2E1B2138, 0x4D2C6DFC, 0x53380D13, 0x650A7354, 0x766A0ABB, 0x81C2C92E, 0x92722C85,
    0xA2BFE8A1, 0xA81A664B, 0xC24B8B70, 0xC76C51A3, 0xD192E819, 0xD6990624, 0xF40E3585, 0x106AA070,
    0x19A4C116, 0x1E376C08, 0x2748774C, 0x34B0BCB5, 0x391C0CB3, 0x4ED8AA4A, 0x5B9CCA4F, 0x682E6FF3,
    0x748F82EE, 0x78A5636F, 0x84C87814, 0x8CC70208, 0x90BEFFFA, 0xA4506CEB, 0xBEF9A3F7, 0xC67178F2,
];

/// SHA-256 initial hash value (FIPS 180-4).
pub const H256: [u32; 8] = [
    0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A, 0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19,
];

/// SHA-512 round constants (FIPS 180-4).
pub const K512: [u64; 80] = [
    0x428A2F98D728AE22,
    0x7137449123EF65CD,
    0xB5C0FBCFEC4D3B2F,
    0xE9B5DBA58189DBBC,
    0x3956C25BF348B538,
    0x59F111F1B605D019,
    0x923F82A4AF194F9B,
    0xAB1C5ED5DA6D8118,
    0xD807AA98A3030242,
    0x12835B0145706FBE,
    0x243185BE4EE4B28C,
    0x550C7DC3D5FFB4E2,
    0x72BE5D74F27B896F,
    0x80DEB1FE3B1696B1,
    0x9BDC06A725C71235,
    0xC19BF174CF692694,
    0xE49B69C19EF14AD2,
    0xEFBE4786384F25E3,
    0x0FC19DC68B8CD5B5,
    0x240CA1CC77AC9C65,
    0x2DE92C6F592B0275,
    0x4A7484AA6EA6E483,
    0x5CB0A9DCBD41FBD4,
    0x76F988DA831153B5,
    0x983E5152EE66DFAB,
    0xA831C66D2DB43210,
    0xB00327C898FB213F,
    0xBF597FC7BEEF0EE4,
    0xC6E00BF33DA88FC2,
    0xD5A79147930AA725,
    0x06CA6351E003826F,
    0x142929670A0E6E70,
    0x27B70A8546D22FFC,
    0x2E1B21385C26C926,
    0x4D2C6DFC5AC42AED,
    0x53380D139D95B3DF,
    0x650A73548BAF63DE,
    0x766A0ABB3C77B2A8,
    0x81C2C92E47EDAEE6,
    0x92722C851482353B,
    0xA2BFE8A14CF10364,
    0xA81A664BBC423001,
    0xC24B8B70D0F89791,
    0xC76C51A30654BE30,
    0xD192E819D6EF5218,
    0xD69906245565A910,
    0xF40E35855771202A,
    0x106AA07032BBD1B8,
    0x19A4C116B8D2D0C8,
    0x1E376C085141AB53,
    0x2748774CDF8EEB99,
    0x34B0BCB5E19B48A8,
    0x391C0CB3C5C95A63,
    0x4ED8AA4AE3418ACB,
    0x5B9CCA4F7763E373,
    0x682E6FF3D6B2B8A3,
    0x748F82EE5DEFB2FC,
    0x78A5636F43172F60,
    0x84C87814A1F0AB72,
    0x8CC702081A6439EC,
    0x90BEFFFA23631E28,
    0xA4506CEBDE82BDE9,
    0xBEF9A3F7B2C67915,
    0xC67178F2E372532B,
    0xCA273ECEEA26619C,
    0xD186B8C721C0C207,
    0xEADA7DD6CDE0EB1E,
    0xF57D4F7FEE6ED178,
    0x06F067AA72176FBA,
    0x0A637DC5A2C898A6,
    0x113F9804BEF90DAE,
    0x1B710B35131C471B,
    0x28DB77F523047D84,
    0x32CAAB7B40C72493,
    0x3C9EBE0A15C9BEBC,
    0x431D67C49C100D4C,
    0x4CC5D4BECB3E42B6,
    0x597F299CFC657E2A,
    0x5FCB6FAB3AD6FAEC,
    0x6C44198C4A475817,
];

/// SHA-512 initial hash value (FIPS 180-4).
pub const H512: [u64; 8] = [
    0x6A09E667F3BCC908,
    0xBB67AE8584CAA73B,
    0x3C6EF372FE94F82B,
    0xA54FF53A5F1D36F1,
    0x510E527FADE682D1,
    0x9B05688C2B3E6C1F,
    0x1F83D9ABFB41BD6B,
    0x5BE0CD19137E2179,
];

fn get32(values: &[u32], index: usize) -> u32 {
    match values.get(index) {
        Some(value) => *value,
        None => 0,
    }
}

fn get64(values: &[u64], index: usize) -> u64 {
    match values.get(index) {
        Some(value) => *value,
        None => 0,
    }
}

fn compress256(state: &mut [u32; 8], block: &[u8; SHA256_BLOCK]) {
    let mut schedule = [0_u32; 16];
    let (chunks, _) = block.as_chunks::<4>();
    for (word, chunk) in schedule.iter_mut().zip(chunks.iter()) {
        *word = u32::from_be_bytes(*chunk);
    }
    let mut a = get32(state, 0);
    let mut b = get32(state, 1);
    let mut c = get32(state, 2);
    let mut d = get32(state, 3);
    let mut e = get32(state, 4);
    let mut f = get32(state, 5);
    let mut g = get32(state, 6);
    let mut h = get32(state, 7);

    for round in 0..64 {
        let index = round & 15;
        let mut w = get32(&schedule, index);
        if round >= 16 {
            let w15 = get32(&schedule, index.wrapping_add(1) & 15);
            let w2 = get32(&schedule, index.wrapping_sub(2) & 15);
            let w7 = get32(&schedule, index.wrapping_sub(7) & 15);
            let s0 = w15.rotate_right(7) ^ w15.rotate_right(18) ^ w15.wrapping_shr(3);
            let s1 = w2.rotate_right(17) ^ w2.rotate_right(19) ^ w2.wrapping_shr(10);
            w = w.wrapping_add(s0).wrapping_add(w7).wrapping_add(s1);
            if let Some(slot) = schedule.get_mut(index) {
                *slot = w;
            }
        }
        let choose = (e & f) ^ ((!e) & g);
        let majority = (a & b) ^ (a & c) ^ (b & c);
        let t1 = h
            .wrapping_add(e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25))
            .wrapping_add(choose)
            .wrapping_add(get32(&K256, round))
            .wrapping_add(w);
        let t2 =
            (a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22)).wrapping_add(majority);
        h = g;
        g = f;
        f = e;
        e = d.wrapping_add(t1);
        d = c;
        c = b;
        b = a;
        a = t1.wrapping_add(t2);
    }

    let mut working = [a, b, c, d, e, f, g, h];
    for (slot, value) in state.iter_mut().zip(working.iter()) {
        *slot = slot.wrapping_add(*value);
    }
    zeroize_volatile_u32(&mut schedule);
    zeroize_volatile_u32(&mut working);
}

fn compress512(state: &mut [u64; 8], block: &[u8; SHA512_BLOCK]) {
    let mut schedule = [0_u64; 16];
    let (chunks, _) = block.as_chunks::<8>();
    for (word, chunk) in schedule.iter_mut().zip(chunks.iter()) {
        *word = u64::from_be_bytes(*chunk);
    }
    let mut a = get64(state, 0);
    let mut b = get64(state, 1);
    let mut c = get64(state, 2);
    let mut d = get64(state, 3);
    let mut e = get64(state, 4);
    let mut f = get64(state, 5);
    let mut g = get64(state, 6);
    let mut h = get64(state, 7);

    for round in 0..80 {
        let index = round & 15;
        let mut w = get64(&schedule, index);
        if round >= 16 {
            let w15 = get64(&schedule, index.wrapping_add(1) & 15);
            let w2 = get64(&schedule, index.wrapping_sub(2) & 15);
            let w7 = get64(&schedule, index.wrapping_sub(7) & 15);
            let s0 = w15.rotate_right(1) ^ w15.rotate_right(8) ^ w15.wrapping_shr(7);
            let s1 = w2.rotate_right(19) ^ w2.rotate_right(61) ^ w2.wrapping_shr(6);
            w = w.wrapping_add(s0).wrapping_add(w7).wrapping_add(s1);
            if let Some(slot) = schedule.get_mut(index) {
                *slot = w;
            }
        }
        let choose = (e & f) ^ ((!e) & g);
        let majority = (a & b) ^ (a & c) ^ (b & c);
        let t1 = h
            .wrapping_add(e.rotate_right(14) ^ e.rotate_right(18) ^ e.rotate_right(41))
            .wrapping_add(choose)
            .wrapping_add(get64(&K512, round))
            .wrapping_add(w);
        let t2 =
            (a.rotate_right(28) ^ a.rotate_right(34) ^ a.rotate_right(39)).wrapping_add(majority);
        h = g;
        g = f;
        f = e;
        e = d.wrapping_add(t1);
        d = c;
        c = b;
        b = a;
        a = t1.wrapping_add(t2);
    }

    let mut working = [a, b, c, d, e, f, g, h];
    for (slot, value) in state.iter_mut().zip(working.iter()) {
        *slot = slot.wrapping_add(*value);
    }
    zeroize_volatile_u64(&mut schedule);
    zeroize_volatile_u64(&mut working);
}

const SHA224_IV: [u32; 8] = [
    0xC1059ED8, 0x367CD507, 0x3070DD17, 0xF70E5939, 0xFFC00B31, 0x68581511, 0x64F98FA7, 0xBEFA4FA4,
];

const SHA384_IV: [u64; 8] = [
    0xCBBB9D5DC1059ED8,
    0x629A292A367CD507,
    0x9159015A3070DD17,
    0x152FECD8F70E5939,
    0x67332667FFC00B31,
    0x8EB44A8768581511,
    0xDB0C2E0D64F98FA7,
    0x47B5481DBEFA4FA4,
];

const SHA512_224_IV: [u64; 8] = [
    0x8C3D37C819544DA2,
    0x73E1996689DCD4D6,
    0x1DFAB7AE32FF9C82,
    0x679DD514582F9FCF,
    0x0F6D2B697BD44DA8,
    0x77E36F7304C48942,
    0x3F9D85A86A1D36C8,
    0x1112E6AD91D692A1,
];

const SHA512_256_IV: [u64; 8] = [
    0x22312194FC2BF72C,
    0x9F555FA3C84C64C2,
    0x2393B86B6F53B151,
    0x963877195940EABD,
    0x96283EE2A88EFFE3,
    0xBE5E1E2553863992,
    0x2B0199FC2C85B8AA,
    0x0EB72DDC81C52CA2,
];

macro_rules! sha256_family {
    ($name:ident, $iv:expr, $output:expr, $doc:expr) => {
        #[doc = $doc]
        #[derive(Clone)]
        pub struct $name {
            state: [u32; 8],
            buffer: [u8; SHA256_BLOCK],
            buffered: usize,
            length_bytes: u64,
        }

        impl $name {
            /// Creates an empty instance.
            pub const fn new() -> Self {
                Self {
                    state: $iv,
                    buffer: [0; SHA256_BLOCK],
                    buffered: 0,
                    length_bytes: 0,
                }
            }

            /// Absorbs input.
            ///
            /// # Errors
            ///
            /// Returns an overflow error when the total length exceeds `u64` bytes.
            pub fn update(&mut self, data: &[u8]) -> Result<()> {
                let length =
                    u64::try_from(data.len()).map_err(|_| Error::overflow(DETAIL_LENGTH))?;
                self.length_bytes = self
                    .length_bytes
                    .checked_add(length)
                    .ok_or(Error::overflow(DETAIL_LENGTH))?;
                self.append_raw(data)
            }

            /// Finalizes and returns the digest.
            ///
            /// # Errors
            ///
            /// Returns an overflow error when the message bit length does not fit in
            /// 64 bits.
            pub fn digest(mut self) -> Result<[u8; $output]> {
                let bit_length = self
                    .length_bytes
                    .checked_mul(8)
                    .ok_or(Error::overflow(DETAIL_LENGTH))?;
                self.append_raw(&[0x80])?;
                while self.buffered != 56 {
                    self.append_raw(&[0])?;
                }
                self.append_raw(&bit_length.to_be_bytes())?;
                let mut full = [0_u8; SHA256_OUTPUT];
                let (chunks, _) = full.as_chunks_mut::<4>();
                for (chunk, word) in chunks.iter_mut().zip(self.state.iter()) {
                    chunk.copy_from_slice(&word.to_be_bytes());
                }
                let mut out = [0_u8; $output];
                out.copy_from_slice(full.get(..$output).unwrap_or_default());
                zeroize_volatile(&mut full);
                Ok(out)
            }

            fn append_raw(&mut self, data: &[u8]) -> Result<()> {
                for byte in data {
                    let index = self.buffered;
                    match self.buffer.get_mut(index) {
                        Some(slot) => *slot = *byte,
                        None => return Err(Error::internal(DETAIL_STATE)),
                    }
                    self.buffered = self.buffered.wrapping_add(1);
                    if self.buffered == SHA256_BLOCK {
                        let mut block = self.buffer;
                        compress256(&mut self.state, &block);
                        zeroize_volatile(&mut block);
                        self.buffered = 0;
                    }
                }
                Ok(())
            }
        }

        impl Drop for $name {
            fn drop(&mut self) {
                zeroize_volatile_u32(&mut self.state);
                zeroize_volatile(&mut self.buffer);
            }
        }

        impl Default for $name {
            fn default() -> Self {
                Self::new()
            }
        }

        impl Hash for $name {
            const OUTPUT_BYTES: usize = $output;

            fn hash(input: &[u8], out: &mut [u8]) -> Result<()> {
                if out.len() != Self::OUTPUT_BYTES {
                    return Err(Error::invalid_length(DETAIL_LENGTH));
                }
                let mut instance = Self::new();
                instance.update(input)?;
                let digest = instance.digest()?;
                out.copy_from_slice(&digest);
                Ok(())
            }
        }
    };
}

macro_rules! sha512_family {
    ($name:ident, $iv:expr, $output:expr, $doc:expr) => {
        #[doc = $doc]
        #[derive(Clone)]
        pub struct $name {
            state: [u64; 8],
            buffer: [u8; SHA512_BLOCK],
            buffered: usize,
            length_bytes: u128,
        }

        impl $name {
            /// Creates an empty instance.
            pub const fn new() -> Self {
                Self {
                    state: $iv,
                    buffer: [0; SHA512_BLOCK],
                    buffered: 0,
                    length_bytes: 0,
                }
            }

            /// Absorbs input.
            ///
            /// # Errors
            ///
            /// Returns an overflow error when the total length exceeds `u128` bytes.
            pub fn update(&mut self, data: &[u8]) -> Result<()> {
                let length = match u64::try_from(data.len()) {
                    Ok(length) => u128::from(length),
                    Err(_) => return Err(Error::overflow(DETAIL_LENGTH)),
                };
                self.length_bytes = self
                    .length_bytes
                    .checked_add(length)
                    .ok_or(Error::overflow(DETAIL_LENGTH))?;
                self.append_raw(data)
            }

            /// Finalizes and returns the digest.
            ///
            /// # Errors
            ///
            /// Returns an overflow error when the message bit length does not fit in
            /// 128 bits.
            pub fn digest(mut self) -> Result<[u8; $output]> {
                let bit_length = self
                    .length_bytes
                    .checked_mul(8)
                    .ok_or(Error::overflow(DETAIL_LENGTH))?;
                self.append_raw(&[0x80])?;
                while self.buffered != 112 {
                    self.append_raw(&[0])?;
                }
                self.append_raw(&bit_length.to_be_bytes())?;
                let mut full = [0_u8; SHA512_OUTPUT];
                let (chunks, _) = full.as_chunks_mut::<8>();
                for (chunk, word) in chunks.iter_mut().zip(self.state.iter()) {
                    chunk.copy_from_slice(&word.to_be_bytes());
                }
                let mut out = [0_u8; $output];
                out.copy_from_slice(full.get(..$output).unwrap_or_default());
                zeroize_volatile(&mut full);
                Ok(out)
            }

            fn append_raw(&mut self, data: &[u8]) -> Result<()> {
                for byte in data {
                    let index = self.buffered;
                    match self.buffer.get_mut(index) {
                        Some(slot) => *slot = *byte,
                        None => return Err(Error::internal(DETAIL_STATE)),
                    }
                    self.buffered = self.buffered.wrapping_add(1);
                    if self.buffered == SHA512_BLOCK {
                        let mut block = self.buffer;
                        compress512(&mut self.state, &block);
                        zeroize_volatile(&mut block);
                        self.buffered = 0;
                    }
                }
                Ok(())
            }
        }

        impl Drop for $name {
            fn drop(&mut self) {
                zeroize_volatile_u64(&mut self.state);
                zeroize_volatile(&mut self.buffer);
            }
        }

        impl Default for $name {
            fn default() -> Self {
                Self::new()
            }
        }

        impl Hash for $name {
            const OUTPUT_BYTES: usize = $output;

            fn hash(input: &[u8], out: &mut [u8]) -> Result<()> {
                if out.len() != Self::OUTPUT_BYTES {
                    return Err(Error::invalid_length(DETAIL_LENGTH));
                }
                let mut instance = Self::new();
                instance.update(input)?;
                let digest = instance.digest()?;
                out.copy_from_slice(&digest);
                Ok(())
            }
        }
    };
}

sha256_family!(Sha224, SHA224_IV, 28, "Streaming SHA-224.");
sha256_family!(Sha256, H256, 32, "Streaming SHA-256.");
sha512_family!(Sha384, SHA384_IV, 48, "Streaming SHA-384.");
sha512_family!(Sha512, H512, 64, "Streaming SHA-512.");
sha512_family!(Sha512Trunc224, SHA512_224_IV, 28, "Streaming SHA-512/224.");
sha512_family!(Sha512Trunc256, SHA512_256_IV, 32, "Streaming SHA-512/256.");
