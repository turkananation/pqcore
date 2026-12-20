//! FIPS 205 Section 4.2 address encoding.
//!
//! An address is 32 bytes: layer (4) || tree (12) || type (4) ||
//! type-specific fields (12), all big-endian. The SHA-2 hash functions absorb
//! the compressed form of Figure 18 instead: the low byte of the layer, the
//! low eight bytes of the tree, the low byte of the type, and the twelve
//! type-specific bytes.

/// FIPS 205 Table 1 address types.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AddressType {
    /// `WOTS_HASH`.
    WotsHash,
    /// `WOTS_PK`.
    WotsPk,
    /// `TREE`.
    Tree,
    /// `FORS_TREE`.
    ForsTree,
    /// `FORS_ROOTS`.
    ForsRoots,
    /// `WOTS_PRF`.
    WotsPrf,
    /// `FORS_PRF`.
    ForsPrf,
}

impl AddressType {
    /// Returns the encoded 32-bit value.
    pub const fn value(self) -> u32 {
        match self {
            Self::WotsHash => 0,
            Self::WotsPk => 1,
            Self::Tree => 2,
            Self::ForsTree => 3,
            Self::ForsRoots => 4,
            Self::WotsPrf => 5,
            Self::ForsPrf => 6,
        }
    }
}

/// Byte length of an address.
pub const ADDRESS_BYTES: usize = 32;
/// Byte length of the compressed address absorbed by SHA-2.
pub const COMPRESSED_ADDRESS_BYTES: usize = 22;

const LAYER_OFFSET: usize = 0;
const TREE_OFFSET: usize = 4;
const TYPE_OFFSET: usize = 16;
const KEY_PAIR_OFFSET: usize = 20;
const CHAIN_OR_HEIGHT_OFFSET: usize = 24;
const HASH_OR_INDEX_OFFSET: usize = 28;

/// A FIPS 205 address.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Address {
    bytes: [u8; ADDRESS_BYTES],
}

impl Address {
    /// Creates the all-zero address.
    pub const fn new() -> Self {
        Self {
            bytes: [0_u8; ADDRESS_BYTES],
        }
    }

    /// Copies a 32-byte encoding.
    pub const fn from_bytes(bytes: [u8; ADDRESS_BYTES]) -> Self {
        Self { bytes }
    }

    /// Borrows the 32-byte encoding.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Returns the FIPS 205 Figure 18 compressed encoding.
    pub fn compressed(&self) -> [u8; COMPRESSED_ADDRESS_BYTES] {
        let mut output = [0_u8; COMPRESSED_ADDRESS_BYTES];
        let type_byte = self.bytes.get(19).copied().unwrap_or(0);
        if let Some(slot) = output.first_mut() {
            *slot = self.bytes.get(3).copied().unwrap_or(0);
        }
        copy_at(&self.bytes, 8, &mut output, 1, 8);
        if let Some(slot) = output.get_mut(9) {
            *slot = type_byte;
        }
        copy_at(&self.bytes, 20, &mut output, 10, 12);
        output
    }

    /// Sets the layer word.
    pub fn set_layer(&mut self, layer: u32) {
        self.set_u32(LAYER_OFFSET, layer);
    }

    /// Sets the 12-byte tree word from its low 64 bits.
    pub fn set_tree(&mut self, tree: u64) {
        let high = u32::try_from(tree.wrapping_shr(32)).unwrap_or(0);
        let low = u32::try_from(tree & 0xFFFF_FFFF).unwrap_or(0);
        self.set_u32(TREE_OFFSET, 0);
        self.set_u32(TREE_OFFSET.wrapping_add(4), high);
        self.set_u32(TREE_OFFSET.wrapping_add(8), low);
    }

    /// Sets the type and clears the twelve type-specific bytes.
    pub fn set_type_and_clear(&mut self, kind: AddressType) {
        self.set_u32(TYPE_OFFSET, kind.value());
        if let Some(tail) = self.bytes.get_mut(KEY_PAIR_OFFSET..) {
            for byte in tail.iter_mut() {
                *byte = 0;
            }
        }
    }

    /// Sets the key-pair word.
    pub fn set_key_pair(&mut self, key_pair: u32) {
        self.set_u32(KEY_PAIR_OFFSET, key_pair);
    }

    /// Returns the key-pair word.
    pub fn key_pair(&self) -> u32 {
        self.get_u32(KEY_PAIR_OFFSET)
    }

    /// Sets the chain word.
    pub fn set_chain(&mut self, chain: u32) {
        self.set_u32(CHAIN_OR_HEIGHT_OFFSET, chain);
    }

    /// Sets the tree-height word.
    pub fn set_tree_height(&mut self, height: u32) {
        self.set_u32(CHAIN_OR_HEIGHT_OFFSET, height);
    }

    /// Sets the hash-address word.
    pub fn set_hash(&mut self, hash: u32) {
        self.set_u32(HASH_OR_INDEX_OFFSET, hash);
    }

    /// Sets the tree-index word.
    pub fn set_tree_index(&mut self, index: u32) {
        self.set_u32(HASH_OR_INDEX_OFFSET, index);
    }

    fn set_u32(&mut self, offset: usize, value: u32) {
        if let Some(slot) = self.bytes.get_mut(offset..offset.wrapping_add(4)) {
            slot.copy_from_slice(&value.to_be_bytes());
        }
    }

    fn get_u32(&self, offset: usize) -> u32 {
        self.bytes
            .get(offset..offset.wrapping_add(4))
            .and_then(|chunk| <[u8; 4]>::try_from(chunk).ok())
            .map(u32::from_be_bytes)
            .unwrap_or(0)
    }
}

impl Default for Address {
    fn default() -> Self {
        Self::new()
    }
}

fn copy_at(
    source: &[u8],
    source_offset: usize,
    target: &mut [u8],
    target_offset: usize,
    length: usize,
) {
    let Some(from) = source.get(source_offset..source_offset.saturating_add(length)) else {
        return;
    };
    let Some(to) = target.get_mut(target_offset..target_offset.saturating_add(length)) else {
        return;
    };
    to.copy_from_slice(from);
}

#[cfg(test)]
mod tests {
    use super::{Address, AddressType, COMPRESSED_ADDRESS_BYTES};

    #[test]
    fn fields_are_big_endian_words() {
        let mut address = Address::new();
        address.set_layer(3);
        address.set_tree(0x0102_0304_0506_0708);
        address.set_type_and_clear(AddressType::ForsTree);
        address.set_key_pair(0x1122_3344);
        address.set_tree_height(0x5566_7788);
        address.set_tree_index(0x99AA_BBCC);
        let bytes = address.as_bytes();
        assert_eq!(
            bytes,
            &[
                0, 0, 0, 3, // layer
                0, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8, // tree (12)
                0, 0, 0, 3, // type
                0x11, 0x22, 0x33, 0x44, // key pair
                0x55, 0x66, 0x77, 0x88, // height
                0x99, 0xAA, 0xBB, 0xCC, // index
            ]
        );
        assert_eq!(address.key_pair(), 0x1122_3344);
    }

    #[test]
    fn compressed_address_drops_high_zero_bytes() {
        let mut address = Address::new();
        address.set_layer(1);
        address.set_tree(0x0102_0304_0506_0708);
        address.set_type_and_clear(AddressType::WotsHash);
        address.set_key_pair(0x1122_3344);
        address.set_chain(0x5566_7788);
        address.set_hash(0x99AA_BBCC);
        let compressed = address.compressed();
        assert_eq!(compressed.len(), COMPRESSED_ADDRESS_BYTES);
        assert_eq!(&compressed[..1], &[1]);
        assert_eq!(&compressed[1..9], &[1, 2, 3, 4, 5, 6, 7, 8]);
        assert_eq!(&compressed[9..10], &[0]);
        assert_eq!(
            &compressed[10..],
            &[
                0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC
            ]
        );
    }

    #[test]
    fn set_type_clears_specific_fields() {
        let mut address = Address::new();
        address.set_key_pair(7);
        address.set_chain(9);
        address.set_hash(11);
        address.set_type_and_clear(AddressType::Tree);
        assert_eq!(address.key_pair(), 0);
        assert_eq!(address.as_bytes().get(20..), Some(&[0_u8; 12][..]));
    }
}
