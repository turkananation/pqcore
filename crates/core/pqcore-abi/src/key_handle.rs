//! Canonical 32-bit key handle shared by every layer.
//!
//! # Encoding (decision D3, ADR 0006)
//!
//! ```text
//! bits 31..24  key class       (8 bits, 0 = none)
//! bits 23..16  generation      (8 bits, 0 = invalid)
//! bits 15..0   slot index      (16 bits)
//! ```
//!
//! The value `0` means "no key" and is the only valid handle with class zero.
//! A non-zero handle requires both a known non-zero class and a non-zero
//! generation. The slot index may be zero.
//!
//! The layout is a fixed-width `u32` so it fits the HAL descriptor
//! `key_handle` word and any firmware register. It is deliberately not the
//! 64-bit object-handle encoding used by `pqcore`, `pqforge_hal`, and
//! `pqfoundry` for API objects: a key handle names key material, not a live
//! Rust object.
//!
//! Generation rollover (after 255 reuses of a slot) must retire the slot; this
//! crate never wraps a generation.

use crate::error::{AbiError, AbiResult};

/// Purpose class of a key handle.
#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum KeyClass {
    /// No key (the zero handle).
    None = 0,
    /// ML-KEM encapsulation or decapsulation key.
    MlKem = 1,
    /// ML-DSA signing or verification key.
    MlDsa = 2,
    /// SLH-DSA signing or verification key.
    SlhDsa = 3,
    /// LMS/HSS signing or verification key.
    Lms = 4,
    /// XMSS/XMSS^MT signing or verification key.
    Xmss = 5,
    /// HQC key.
    Hqc = 6,
    /// FN-DSA key.
    FnDsa = 7,
    /// Provisioning or custody key.
    Provisioning = 8,
    /// Attestation key.
    Attestation = 9,
}

impl KeyClass {
    /// Returns the stable numeric value.
    pub const fn raw(self) -> u8 {
        match self {
            Self::None => 0,
            Self::MlKem => 1,
            Self::MlDsa => 2,
            Self::SlhDsa => 3,
            Self::Lms => 4,
            Self::Xmss => 5,
            Self::Hqc => 6,
            Self::FnDsa => 7,
            Self::Provisioning => 8,
            Self::Attestation => 9,
        }
    }

    /// Decodes a class value, returning `None` for unknown values.
    ///
    /// Unknown classes are rejected rather than treated as a wildcard so a
    /// newer producer cannot smuggle a key past an older consumer's policy.
    pub const fn from_raw(raw: u8) -> Option<Self> {
        match raw {
            0 => Some(Self::None),
            1 => Some(Self::MlKem),
            2 => Some(Self::MlDsa),
            3 => Some(Self::SlhDsa),
            4 => Some(Self::Lms),
            5 => Some(Self::Xmss),
            6 => Some(Self::Hqc),
            7 => Some(Self::FnDsa),
            8 => Some(Self::Provisioning),
            9 => Some(Self::Attestation),
            _ => None,
        }
    }
}

/// Canonical key handle.
///
/// See the [module documentation](self) for the bit layout. The handle is not
/// a secret, but it must never be the only authorization for a key operation:
/// the key table still enforces generation and policy.
#[repr(transparent)]
#[derive(Clone, Copy, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct KeyHandle(u32);

const fn class_byte(raw: u32) -> u8 {
    let [class, _, _, _] = raw.to_be_bytes();
    class
}

const fn generation_byte(raw: u32) -> u8 {
    let [_, generation, _, _] = raw.to_be_bytes();
    generation
}

const fn slot_word(raw: u32) -> u16 {
    let [_, _, high, low] = raw.to_be_bytes();
    u16::from_be_bytes([high, low])
}

impl KeyHandle {
    /// The "no key" handle.
    pub const NONE: Self = Self(0);
    /// Number of bits in the slot field.
    pub const SLOT_BITS: u32 = 16;
    /// Number of bits in the generation field.
    pub const GENERATION_BITS: u32 = 8;
    /// Number of bits in the class field.
    pub const CLASS_BITS: u32 = 8;

    /// Builds a handle from its fields.
    ///
    /// # Errors
    ///
    /// Rejects the `None` class, an unknown class, or generation zero.
    pub const fn new(class: KeyClass, generation: u8, slot: u16) -> AbiResult<Self> {
        if matches!(class, KeyClass::None) {
            return Err(AbiError::InvalidKeyClass);
        }
        if generation == 0 {
            return Err(AbiError::InvalidGeneration);
        }
        let [slot_high, slot_low] = slot.to_be_bytes();
        Ok(Self(u32::from_be_bytes([
            class.raw(),
            generation,
            slot_high,
            slot_low,
        ])))
    }

    /// Decodes a raw value.
    ///
    /// Zero decodes to [`KeyHandle::NONE`]. Any other value must carry a known
    /// non-zero class and a non-zero generation.
    ///
    /// # Errors
    ///
    /// Rejects an unknown class or generation zero.
    pub const fn from_raw(raw: u32) -> AbiResult<Self> {
        if raw == 0 {
            return Ok(Self::NONE);
        }
        let class = match KeyClass::from_raw(class_byte(raw)) {
            Some(class) => class,
            None => return Err(AbiError::InvalidKeyClass),
        };
        if matches!(class, KeyClass::None) {
            return Err(AbiError::InvalidKeyClass);
        }
        if generation_byte(raw) == 0 {
            return Err(AbiError::InvalidGeneration);
        }
        Ok(Self(raw))
    }

    /// Returns the raw 32-bit value for a register or descriptor.
    pub const fn raw(self) -> u32 {
        self.0
    }

    /// Returns `true` for the "no key" handle.
    pub const fn is_none(self) -> bool {
        self.0 == 0
    }

    /// Returns the key class, or [`KeyClass::None`] for the zero handle.
    pub const fn class(self) -> KeyClass {
        match KeyClass::from_raw(class_byte(self.0)) {
            Some(class) => class,
            None => KeyClass::None,
        }
    }

    /// Returns the generation field (zero only for [`KeyHandle::NONE`]).
    pub const fn generation(self) -> u8 {
        generation_byte(self.0)
    }

    /// Returns the slot index.
    pub const fn slot(self) -> u16 {
        slot_word(self.0)
    }
}

impl core::fmt::Debug for KeyHandle {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        if self.is_none() {
            return formatter.write_str("KeyHandle::NONE");
        }
        formatter
            .debug_struct("KeyHandle")
            .field("class", &self.class())
            .field("generation", &self.generation())
            .field("slot", &self.slot())
            .finish()
    }
}
