//! 32-byte XMSS address encoding (RFC 8391 Section 2.5).
//!
//! Layout: layer (4) || tree (8) || type (4) || four type-specific words.
//! Changing the type clears the type-specific words.

/// Address type.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AddressType {
    /// OTS hash address.
    Ots,
    /// L-tree address.
    LTree,
    /// Hash tree address.
    HashTree,
}

impl AddressType {
    /// Returns the encoded numeric value.
    pub const fn value(self) -> u32 {
        match self {
            Self::Ots => 0,
            Self::LTree => 1,
            Self::HashTree => 2,
        }
    }
}

/// Byte length of an address.
pub const ADDRESS_BYTES: usize = 32;

/// An XMSS address.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Address {
    words: [u32; 8],
}

impl Address {
    /// Creates the all-zero address.
    pub const fn new() -> Self {
        Self { words: [0; 8] }
    }

    /// Creates an address from its 32-byte encoding.
    pub fn from_bytes(bytes: &[u8; ADDRESS_BYTES]) -> Self {
        let mut words = [0_u32; 8];
        for (word, chunk) in words.iter_mut().zip(bytes.chunks_exact(4)) {
            *word = <[u8; 4]>::try_from(chunk)
                .map(u32::from_be_bytes)
                .unwrap_or(0);
        }
        Self { words }
    }

    /// Encodes the address.
    pub fn to_bytes(self) -> [u8; ADDRESS_BYTES] {
        let mut out = [0_u8; ADDRESS_BYTES];
        for (chunk, word) in out.chunks_exact_mut(4).zip(self.words) {
            chunk.copy_from_slice(&word.to_be_bytes());
        }
        out
    }

    /// Sets the layer word.
    pub fn set_layer(&mut self, layer: u32) {
        self.words[0] = layer;
    }

    /// Sets the 64-bit tree word.
    pub fn set_tree(&mut self, tree: u64) {
        self.words[1] = u32::try_from(tree >> 32).unwrap_or(0);
        self.words[2] = u32::try_from(tree & 0xFFFF_FFFF).unwrap_or(0);
    }

    /// Returns the 64-bit tree word.
    pub fn tree(&self) -> u64 {
        (u64::from(self.words[1]) << 32) | u64::from(self.words[2])
    }

    /// Sets the type and clears the type-specific words.
    pub fn set_type(&mut self, kind: AddressType) {
        self.words[3] = kind.value();
        self.words[4] = 0;
        self.words[5] = 0;
        self.words[6] = 0;
        self.words[7] = 0;
    }

    /// Sets the OTS/L-tree address word.
    pub fn set_ots_address(&mut self, value: u32) {
        self.words[4] = value;
    }

    /// Sets the L-tree address word.
    pub fn set_ltree_address(&mut self, value: u32) {
        self.words[4] = value;
    }

    /// Sets the chain-address word.
    pub fn set_chain_address(&mut self, value: u32) {
        self.words[5] = value;
    }

    /// Sets the tree-height word.
    pub fn set_tree_height(&mut self, value: u32) {
        self.words[5] = value;
    }

    /// Sets the hash-address word.
    pub fn set_hash_address(&mut self, value: u32) {
        self.words[6] = value;
    }

    /// Sets the tree-index word.
    pub fn set_tree_index(&mut self, value: u32) {
        self.words[6] = value;
    }

    /// Sets the keyAndMask word.
    pub fn set_key_and_mask(&mut self, value: u32) {
        self.words[7] = value;
    }

    /// Returns the keyAndMask word.
    pub fn key_and_mask(&self) -> u32 {
        self.words[7]
    }
}

impl Default for Address {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::{Address, AddressType};

    #[test]
    fn words_are_big_endian() {
        let mut address = Address::new();
        address.set_layer(1);
        address.set_tree(0x0102_0304_0506_0708);
        address.set_type(AddressType::Ots);
        address.set_ots_address(9);
        address.set_chain_address(10);
        address.set_hash_address(11);
        address.set_key_and_mask(12);
        let bytes = address.to_bytes();
        assert_eq!(
            &bytes[..],
            &[
                0, 0, 0, 1, // layer
                1, 2, 3, 4, 5, 6, 7, 8, // tree (8)
                0, 0, 0, 0, // type
                0, 0, 0, 9, // ots
                0, 0, 0, 10, // chain
                0, 0, 0, 11, // hash
                0, 0, 0, 12, // keyAndMask
            ]
        );
        assert_eq!(Address::from_bytes(&bytes), address);
        assert_eq!(address.tree(), 0x0102_0304_0506_0708);
    }

    #[test]
    fn changing_type_clears_specific_words() {
        let mut address = Address::new();
        address.set_ots_address(7);
        address.set_chain_address(8);
        address.set_hash_address(9);
        address.set_key_and_mask(10);
        address.set_type(AddressType::HashTree);
        assert_eq!(address.to_bytes().get(16..), Some(&[0_u8; 16][..]));
    }
}
