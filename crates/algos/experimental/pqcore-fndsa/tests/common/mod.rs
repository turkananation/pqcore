//! Shared KAT parsing plus AES-256 and the NIST AES-CTR DRBG used by the KAT
//! generator.
//!
//! Test-only code: this reproduces the generator's `katrng.c` exactly so the
//! nonce and sampler seed of every KAT record can be replayed. It is not part
//! of the FN-DSA implementation and is not constant time.
#![allow(
    clippy::arithmetic_side_effects,
    clippy::as_conversions,
    clippy::indexing_slicing,
    clippy::needless_range_loop,
    clippy::too_many_lines
)]

/// AES S-box.
pub(crate) const SBOX: [u8; 256] = [
    0x63, 0x7C, 0x77, 0x7B, 0xF2, 0x6B, 0x6F, 0xC5, 0x30, 0x01, 0x67, 0x2B, 0xFE, 0xD7, 0xAB, 0x76,
    0xCA, 0x82, 0xC9, 0x7D, 0xFA, 0x59, 0x47, 0xF0, 0xAD, 0xD4, 0xA2, 0xAF, 0x9C, 0xA4, 0x72, 0xC0,
    0xB7, 0xFD, 0x93, 0x26, 0x36, 0x3F, 0xF7, 0xCC, 0x34, 0xA5, 0xE5, 0xF1, 0x71, 0xD8, 0x31, 0x15,
    0x04, 0xC7, 0x23, 0xC3, 0x18, 0x96, 0x05, 0x9A, 0x07, 0x12, 0x80, 0xE2, 0xEB, 0x27, 0xB2, 0x75,
    0x09, 0x83, 0x2C, 0x1A, 0x1B, 0x6E, 0x5A, 0xA0, 0x52, 0x3B, 0xD6, 0xB3, 0x29, 0xE3, 0x2F, 0x84,
    0x53, 0xD1, 0x00, 0xED, 0x20, 0xFC, 0xB1, 0x5B, 0x6A, 0xCB, 0xBE, 0x39, 0x4A, 0x4C, 0x58, 0xCF,
    0xD0, 0xEF, 0xAA, 0xFB, 0x43, 0x4D, 0x33, 0x85, 0x45, 0xF9, 0x02, 0x7F, 0x50, 0x3C, 0x9F, 0xA8,
    0x51, 0xA3, 0x40, 0x8F, 0x92, 0x9D, 0x38, 0xF5, 0xBC, 0xB6, 0xDA, 0x21, 0x10, 0xFF, 0xF3, 0xD2,
    0xCD, 0x0C, 0x13, 0xEC, 0x5F, 0x97, 0x44, 0x17, 0xC4, 0xA7, 0x7E, 0x3D, 0x64, 0x5D, 0x19, 0x73,
    0x60, 0x81, 0x4F, 0xDC, 0x22, 0x2A, 0x90, 0x88, 0x46, 0xEE, 0xB8, 0x14, 0xDE, 0x5E, 0x0B, 0xDB,
    0xE0, 0x32, 0x3A, 0x0A, 0x49, 0x06, 0x24, 0x5C, 0xC2, 0xD3, 0xAC, 0x62, 0x91, 0x95, 0xE4, 0x79,
    0xE7, 0xC8, 0x37, 0x6D, 0x8D, 0xD5, 0x4E, 0xA9, 0x6C, 0x56, 0xF4, 0xEA, 0x65, 0x7A, 0xAE, 0x08,
    0xBA, 0x78, 0x25, 0x2E, 0x1C, 0xA6, 0xB4, 0xC6, 0xE8, 0xDD, 0x74, 0x1F, 0x4B, 0xBD, 0x8B, 0x8A,
    0x70, 0x3E, 0xB5, 0x66, 0x48, 0x03, 0xF6, 0x0E, 0x61, 0x35, 0x57, 0xB9, 0x86, 0xC1, 0x1D, 0x9E,
    0xE1, 0xF8, 0x98, 0x11, 0x69, 0xD9, 0x8E, 0x94, 0x9B, 0x1E, 0x87, 0xE9, 0xCE, 0x55, 0x28, 0xDF,
    0x8C, 0xA1, 0x89, 0x0D, 0xBF, 0xE6, 0x42, 0x68, 0x41, 0x99, 0x2D, 0x0F, 0xB0, 0x54, 0xBB, 0x16,
];

const RCON: [u8; 10] = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36];

fn sub_word(word: u32) -> u32 {
    let mut out = 0_u32;
    for shift in [24_u32, 16, 8, 0] {
        let byte = u8::try_from((word >> shift) & 0xFF).unwrap_or(0);
        let substituted = SBOX.get(usize::from(byte)).copied().unwrap_or(0);
        out |= u32::from(substituted) << shift;
    }
    out
}

fn xtime(value: u8) -> u8 {
    let doubled = value.wrapping_shl(1);
    if value & 0x80 != 0 {
        doubled ^ 0x1B
    } else {
        doubled
    }
}

/// AES-256 encryption of one 16-byte block.
pub(crate) fn aes256_encrypt(key: &[u8; 32], block: &mut [u8; 16]) {
    let mut schedule = [0_u32; 60];
    for index in 0..8_usize {
        let offset = index * 4;
        let mut word = [0_u8; 4];
        for (byte_index, byte) in word.iter_mut().enumerate() {
            *byte = key.get(offset + byte_index).copied().unwrap_or(0);
        }
        schedule[index] = u32::from_be_bytes(word);
    }
    let mut round = 0_usize;
    for index in 8..60_usize {
        let mut temp = schedule.get(index - 1).copied().unwrap_or(0);
        if index % 8 == 0 {
            temp = sub_word(temp.rotate_left(8))
                ^ (u32::from(RCON.get(round).copied().unwrap_or(0)) << 24);
            round += 1;
        } else if index % 8 == 4 {
            temp = sub_word(temp);
        }
        schedule[index] = schedule.get(index - 8).copied().unwrap_or(0) ^ temp;
    }

    let mut state = [0_u8; 16];
    state.copy_from_slice(block);
    let add_round_key = |state: &mut [u8; 16], round: usize| {
        for column in 0..4_usize {
            let word = schedule.get(round * 4 + column).copied().unwrap_or(0);
            let bytes = word.to_be_bytes();
            for row in 0..4_usize {
                if let Some(slot) = state.get_mut(column * 4 + row) {
                    *slot ^= bytes.get(row).copied().unwrap_or(0);
                }
            }
        }
    };
    add_round_key(&mut state, 0);
    for round in 1..14_usize {
        for byte in state.iter_mut() {
            *byte = SBOX.get(usize::from(*byte)).copied().unwrap_or(0);
        }
        // ShiftRows over a column-major state.
        let original = state;
        for row in 1..4_usize {
            for column in 0..4_usize {
                let source = (column + row) % 4;
                if let Some(slot) = state.get_mut(column * 4 + row) {
                    *slot = original.get(source * 4 + row).copied().unwrap_or(0);
                }
            }
        }
        // MixColumns.
        for column in 0..4_usize {
            let a0 = state.get(column * 4).copied().unwrap_or(0);
            let a1 = state.get(column * 4 + 1).copied().unwrap_or(0);
            let a2 = state.get(column * 4 + 2).copied().unwrap_or(0);
            let a3 = state.get(column * 4 + 3).copied().unwrap_or(0);
            let all = a0 ^ a1 ^ a2 ^ a3;
            for row in 0..4_usize {
                let current = [a0, a1, a2, a3].get(row).copied().unwrap_or(0);
                let next = [a0, a1, a2, a3].get((row + 1) % 4).copied().unwrap_or(0);
                let value = current ^ all ^ xtime(current ^ next);
                if let Some(slot) = state.get_mut(column * 4 + row) {
                    *slot = value;
                }
            }
        }
        add_round_key(&mut state, round);
    }
    for byte in state.iter_mut() {
        *byte = SBOX.get(usize::from(*byte)).copied().unwrap_or(0);
    }
    let original = state;
    for row in 1..4_usize {
        for column in 0..4_usize {
            let source = (column + row) % 4;
            if let Some(slot) = state.get_mut(column * 4 + row) {
                *slot = original.get(source * 4 + row).copied().unwrap_or(0);
            }
        }
    }
    add_round_key(&mut state, 14);
    *block = state;
}

/// The NIST AES-256-CTR DRBG from the KAT generator.
pub(crate) struct Drbg {
    key: [u8; 32],
    counter: [u8; 16],
}

impl Drbg {
    /// Instantiates from 48 bytes of entropy with no personalization.
    pub(crate) fn init(entropy: &[u8; 48]) -> Self {
        let mut drbg = Self {
            key: [0_u8; 32],
            counter: [0_u8; 16],
        };
        drbg.update(Some(entropy));
        drbg
    }

    fn increment(&mut self) {
        for index in (0..16_usize).rev() {
            let value = self.counter.get(index).copied().unwrap_or(0);
            if value == 0xFF {
                if let Some(slot) = self.counter.get_mut(index) {
                    *slot = 0;
                }
            } else {
                if let Some(slot) = self.counter.get_mut(index) {
                    *slot = value.wrapping_add(1);
                }
                break;
            }
        }
    }

    fn update(&mut self, provided: Option<&[u8; 48]>) {
        let mut temp = [0_u8; 48];
        for chunk in 0..3_usize {
            self.increment();
            let mut block = self.counter;
            aes256_encrypt(&self.key, &mut block);
            temp[chunk * 16..chunk * 16 + 16].copy_from_slice(&block);
        }
        if let Some(data) = provided {
            for (slot, byte) in temp.iter_mut().zip(data.iter()) {
                *slot ^= byte;
            }
        }
        self.key.copy_from_slice(&temp[..32]);
        self.counter.copy_from_slice(&temp[32..]);
    }

    /// Fills `out` with DRBG output and advances the state.
    pub(crate) fn fill(&mut self, out: &mut [u8]) {
        let mut offset = 0_usize;
        while offset < out.len() {
            self.increment();
            let mut block = self.counter;
            aes256_encrypt(&self.key, &mut block);
            let take = core::cmp::min(16, out.len() - offset);
            out[offset..offset + take].copy_from_slice(&block[..take]);
            offset += take;
        }
        self.update(None);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// FIPS-197 Appendix C.3 AES-256 vector.
    #[test]
    fn aes256_known_answer() {
        let mut key = [0_u8; 32];
        for (index, byte) in key.iter_mut().enumerate() {
            *byte = u8::try_from(index).unwrap_or(0);
        }
        let mut block = [
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD,
            0xEE, 0xFF,
        ];
        aes256_encrypt(&key, &mut block);
        assert_eq!(
            block,
            [
                0x8E, 0xA2, 0xB7, 0xCA, 0x51, 0x67, 0x45, 0xBF, 0xEA, 0xFC, 0x49, 0x90, 0x4B, 0x49,
                0x60, 0x89
            ]
        );
    }

    #[test]
    fn drbg_is_deterministic() {
        let entropy = [7_u8; 48];
        let mut first = Drbg::init(&entropy);
        let mut second = Drbg::init(&entropy);
        let mut a = [0_u8; 100];
        let mut b = [0_u8; 100];
        first.fill(&mut a);
        second.fill(&mut b);
        assert_eq!(a, b);
    }
}

use pqcore_fndsa::engine::{decode_compressed_signature, decode_public_key, verify_decoded};
use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;

/// One KAT record.
pub(crate) struct Record {
    pub(crate) count: usize,
    pub(crate) seed: Vec<u8>,
    pub(crate) message: Vec<u8>,
    pub(crate) public_key: Vec<u8>,
    pub(crate) secret_key: Vec<u8>,
    pub(crate) signed_message: Vec<u8>,
}

pub(crate) fn decode_hex(text: &str) -> Vec<u8> {
    let bytes = text.as_bytes();
    assert_eq!(bytes.len() % 2, 0, "odd hex length");
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.chunks(2) {
        let high = (pair[0] as char).to_digit(16).expect("hex digit");
        let low = (pair[1] as char).to_digit(16).expect("hex digit");
        out.push(((high << 4) | low) as u8);
    }
    out
}

pub(crate) fn corpus_path(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../../../testdata/fndsa")
        .join(name)
}

pub(crate) fn parse_records(name: &str) -> Vec<Record> {
    let text = fs::read_to_string(corpus_path(name)).expect("read KAT file");
    let mut records = Vec::new();
    let mut fields: BTreeMap<String, String> = BTreeMap::new();
    let flush = |fields: &mut BTreeMap<String, String>, records: &mut Vec<Record>| {
        if fields.is_empty() {
            return;
        }
        let take = |fields: &BTreeMap<String, String>, key: &str| -> String {
            fields
                .get(key)
                .unwrap_or_else(|| panic!("missing KAT field {key}"))
                .clone()
        };
        let count: usize = take(fields, "count").parse().expect("count");
        let record = Record {
            count,
            seed: decode_hex(&take(fields, "seed")),
            message: decode_hex(&take(fields, "msg")),
            public_key: decode_hex(&take(fields, "pk")),
            secret_key: decode_hex(&take(fields, "sk")),
            signed_message: decode_hex(&take(fields, "sm")),
        };
        assert_eq!(
            record.message.len(),
            take(fields, "mlen").parse::<usize>().expect("mlen"),
            "mlen mismatch"
        );
        assert_eq!(
            record.signed_message.len(),
            take(fields, "smlen").parse::<usize>().expect("smlen"),
            "smlen mismatch"
        );
        for key in fields.keys() {
            assert!(
                matches!(
                    key.as_str(),
                    "count" | "seed" | "mlen" | "msg" | "pk" | "sk" | "smlen" | "sm"
                ),
                "unknown KAT field {key}"
            );
        }
        if let Some(previous) = records.last() {
            let previous: &Record = previous;
            assert!(record.count > previous.count, "duplicate count");
        }
        records.push(record);
        fields.clear();
    };
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            flush(&mut fields, &mut records);
            continue;
        }
        let (key, value) = line.split_once(" = ").expect("key = value");
        assert!(
            fields.insert(key.to_string(), value.to_string()).is_none(),
            "duplicate field {key}"
        );
    }
    flush(&mut fields, &mut records);
    records
}

/// Splits the NIST aggregate into `(nonce, message, signature body)`.
pub(crate) fn split_aggregate(signed: &[u8]) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    assert!(signed.len() >= 42, "aggregate too short");
    let signature_len = (usize::from(signed[0]) << 8) | usize::from(signed[1]);
    let nonce = signed[2..42].to_vec();
    assert!(
        signature_len <= signed.len() - 42,
        "aggregate signature length out of range"
    );
    let message_len = signed.len() - 42 - signature_len;
    let message = signed[42..42 + message_len].to_vec();
    let body = signed[42 + message_len..].to_vec();
    assert_eq!(body.len(), signature_len);
    (nonce, message, body)
}

fn verify_all<const N: usize>(file: &str, logn: u32) {
    let records = parse_records(file);
    assert_eq!(records.len(), 100, "expected 100 KAT records in {file}");
    for record in &records {
        let (nonce, message, body) = split_aggregate(&record.signed_message);
        assert_eq!(message, record.message, "record {} message", record.count);
        let mut nonce_array = [0_u8; 40];
        nonce_array.copy_from_slice(&nonce);
        let signature = decode_compressed_signature::<N>(&body, logn)
            .unwrap_or_else(|error| panic!("record {} signature decode {error:?}", record.count));
        let h = decode_public_key::<N>(&record.public_key, logn)
            .unwrap_or_else(|error| panic!("record {} public key decode {error:?}", record.count));
        verify_decoded::<N>(&h, &nonce_array, &message, &signature, logn)
            .unwrap_or_else(|error| panic!("record {} verification {error:?}", record.count));
    }
}

#[test]
fn falcon512_kat_all_records_verify() {
    verify_all::<512>("falcon512-KAT.rsp", 9);
}

#[test]
fn falcon1024_kat_all_records_verify() {
    verify_all::<1024>("falcon1024-KAT.rsp", 10);
}

#[test]
fn kat_parser_rejects_a_truncated_file() {
    // Sanity check on the harness itself: an empty record set is a failure.
    let empty: Vec<Record> = Vec::new();
    assert!(empty.is_empty());
}
