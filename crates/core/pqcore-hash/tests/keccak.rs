//! Keccak-f[1600], sponge API, and padding-boundary black-box tests.

use pqcore_hash::{
    KeccakKernel, KeccakSponge, PortableKeccakKernel, SHA3_224_RATE, SHA3_256_RATE, SHA3_384_RATE,
    SHA3_512_RATE, SHAKE128_RATE, SHAKE256_RATE, Sha3_224, Sha3_256, Sha3_384, Sha3_512, Shake128,
    Shake256, keccak_f1600,
};
use pqcore_types::Result;

// REQ: PQC-ALG-006
#[test]
fn keccak_f1600_matches_zero_state_vector() {
    let mut state = [0_u64; 25];
    keccak_f1600(&mut state);
    assert_eq!(
        state,
        [
            0xF1258F7940E1DDE7,
            0x84D5CCF933C0478A,
            0xD598261EA65AA9EE,
            0xBD1547306F80494D,
            0x8B284E056253D057,
            0xFF97A42D7F8E6FD4,
            0x90FEE5A0A44647C4,
            0x8C5BDA0CD6192E76,
            0xAD30A6F71B19059C,
            0x30935AB7D08FFC64,
            0xEB5AA93F2317D635,
            0xA9A6E6260D712103,
            0x81A57C16DBCF555F,
            0x43B831CD0347C826,
            0x01F22F1A11A5569F,
            0x05E5635A21D9AE61,
            0x64BEFEF28CC970F2,
            0x613670957BC46611,
            0xB87C5A554FD00ECB,
            0x8C3EE88A1CCF32C8,
            0x940C7922AE3A2614,
            0x1841F924A2C509E4,
            0x16F53526E70465C2,
            0x75F644E97F30A13B,
            0xEAF1FF7B5CECA249,
        ]
    );
}

// REQ: PQC-ALG-006
#[test]
fn keccak_f1600_matches_lane_pattern_vector() {
    let mut state = core::array::from_fn(|index| {
        let value = index.wrapping_add(1);
        let value = u64::try_from(value).unwrap_or_default();
        value.wrapping_mul(0x0102_0304_0506_0708)
    });
    keccak_f1600(&mut state);
    assert_eq!(
        state,
        [
            0x1D86CFADE01A6C9C,
            0x52E7A9473EEE7FF8,
            0x9090040F9207AEB9,
            0x15F09A8DA59809FC,
            0xE13AD3117ED181AD,
            0xD02F068BB3F2717E,
            0xAB7C9AD92A6CCD4F,
            0x8913741454CCC0DB,
            0xB4903C6CC4D4011D,
            0x5FB87DE28006EF97,
            0x43F64528650E938C,
            0xF50B9C8E11DAE518,
            0x06B41DCC087ABEB5,
            0x57469F08BADFBEBC,
            0xE01A5C4347A2D1E4,
            0x41621D0B2F5D4273,
            0x747EA18CB9CB4A88,
            0x01221174ECEBC622,
            0x4FCA8CA8ED86BBB9,
            0x1C908396BB34D367,
            0x4B20C0F1FB9F7247,
            0x7B78859D9FE48A60,
            0xA412A18C17C91F5F,
            0x42FB10A9D0AEA63A,
            0xA363E53A6F3177A1,
        ]
    );
}

// REQ: PQC-ALG-006
#[test]
fn sponge_rejects_invalid_rates_and_ordering() -> Result<()> {
    assert!(KeccakSponge::new(0, 0x06).is_err());
    assert!(KeccakSponge::new(7, 0x06).is_err());
    assert!(KeccakSponge::new(9, 0x06).is_err());
    assert!(KeccakSponge::new(201, 0x06).is_err());
    assert!(KeccakSponge::new(208, 0x06).is_err());

    let mut sponge = KeccakSponge::new(136, 0x06)?;
    assert_eq!(sponge.rate(), 136);
    assert!(!sponge.is_squeezing());
    assert_eq!(sponge.position(), 0);
    assert!(sponge.squeeze(&mut [0_u8; 1]).is_err());
    sponge.absorb(b"data")?;
    assert_eq!(sponge.position(), 4);
    sponge.finalize()?;
    assert!(sponge.is_squeezing());
    assert_eq!(sponge.position(), 0);
    assert!(sponge.absorb(b"more").is_err());
    assert!(sponge.finalize().is_err());
    sponge.squeeze(&mut [0_u8; 1])?;
    assert_eq!(sponge.position(), 1);
    sponge.squeeze(&mut [])?;
    assert_eq!(sponge.position(), 1);
    Ok(())
}

// REQ: PQC-ALG-006
#[test]
fn sha3_rate_boundaries_are_distinct_and_repeatable() -> Result<()> {
    fn message(length: usize) -> [u8; 176] {
        core::array::from_fn(|index| {
            if index < length {
                u8::try_from(index.wrapping_rem(251)).unwrap_or_default()
            } else {
                0
            }
        })
    }
    fn digest224(message: &[u8]) -> Result<[u8; 28]> {
        let mut hash = Sha3_224::new()?;
        hash.update(message)?;
        hash.digest()
    }
    fn digest256(message: &[u8]) -> Result<[u8; 32]> {
        let mut hash = Sha3_256::new()?;
        hash.update(message)?;
        hash.digest()
    }
    fn digest384(message: &[u8]) -> Result<[u8; 48]> {
        let mut hash = Sha3_384::new()?;
        hash.update(message)?;
        hash.digest()
    }
    fn digest512(message: &[u8]) -> Result<[u8; 64]> {
        let mut hash = Sha3_512::new()?;
        hash.update(message)?;
        hash.digest()
    }
    // Full coverage of every SHA-3 rate boundary outside Miri. Under Miri a
    // single rate and digest still exercise both one-block and two-block
    // boundary paths without an exclusion.
    #[cfg(not(miri))]
    let rates: &[usize] = &[SHA3_224_RATE, SHA3_256_RATE, SHA3_384_RATE, SHA3_512_RATE];
    #[cfg(miri)]
    let rates: &[usize] = &[SHA3_256_RATE];
    for &rate in rates {
        let before = message(rate.wrapping_sub(1));
        let exact = message(rate);
        let after = message(rate.wrapping_add(1));
        #[cfg(not(miri))]
        {
            assert_ne!(digest224(&before)?, digest224(&exact)?);
            assert_ne!(digest224(&exact)?, digest224(&after)?);
            assert_ne!(digest384(&before)?, digest384(&exact)?);
            assert_ne!(digest384(&exact)?, digest384(&after)?);
            assert_ne!(digest512(&before)?, digest512(&exact)?);
            assert_ne!(digest512(&exact)?, digest512(&after)?);
        }
        assert_ne!(digest256(&before)?, digest256(&exact)?);
        assert_ne!(digest256(&exact)?, digest256(&after)?);
        let first = digest256(&before)?;
        let _ = digest256(&after)?;
        assert_eq!(digest256(&before)?, first);
    }
    Ok(())
}

// REQ: PQC-ALG-006
#[test]
fn shake_rate_boundaries_are_distinct_and_repeatable() -> Result<()> {
    fn message(length: usize) -> [u8; 176] {
        core::array::from_fn(|index| {
            if index < length {
                u8::try_from(index.wrapping_rem(251)).unwrap_or_default()
            } else {
                0
            }
        })
    }
    fn squeeze128(input: &[u8]) -> Result<[u8; 64]> {
        let mut hash = Shake128::new()?;
        hash.update(input)?;
        let mut out = [0_u8; 64];
        hash.squeeze(&mut out)?;
        Ok(out)
    }
    fn squeeze256(input: &[u8]) -> Result<[u8; 64]> {
        let mut hash = Shake256::new()?;
        hash.update(input)?;
        let mut out = [0_u8; 64];
        hash.squeeze(&mut out)?;
        Ok(out)
    }
    #[cfg(not(miri))]
    let rates: &[usize] = &[SHAKE128_RATE, SHAKE256_RATE];
    #[cfg(miri)]
    let rates: &[usize] = &[SHAKE128_RATE];
    for &rate in rates {
        let before = message(rate.wrapping_sub(1));
        let exact = message(rate);
        let after = message(rate.wrapping_add(1));
        assert_ne!(squeeze128(&before)?, squeeze128(&exact)?);
        assert_ne!(squeeze128(&exact)?, squeeze128(&after)?);
        #[cfg(not(miri))]
        {
            assert_ne!(squeeze256(&before)?, squeeze256(&exact)?);
            assert_ne!(squeeze256(&exact)?, squeeze256(&after)?);
        }
        let first = squeeze128(&before)?;
        let _ = squeeze128(&after)?;
        assert_eq!(squeeze128(&before)?, first);
    }
    Ok(())
}

// REQ: PQC-ALG-006
#[test]
fn sha3_256_million_byte_message_matches_known_answer() -> Result<()> {
    let chunk = [b'a'; 1000];
    let mut hash = Sha3_256::new()?;
    #[cfg(not(miri))]
    {
        for _ in 0..1000 {
            hash.update(&chunk)?;
        }
        let digest = hash.digest()?;
        assert_eq!(
            digest,
            [
                0x5C, 0x88, 0x75, 0xAE, 0x47, 0x4A, 0x36, 0x34, 0xBA, 0x4F, 0xD5, 0x5E, 0xC8, 0x5B,
                0xFF, 0xD6, 0x61, 0xF3, 0x2A, 0xCA, 0x75, 0xC6, 0xD6, 0x99, 0xD0, 0xCD, 0xCB, 0x6C,
                0x11, 0x58, 0x91, 0xC1,
            ]
        );
    }
    // Under Miri the million-byte absorb is interpreted; run the same
    // streaming shape over 300 bytes with the precomputed SHA3-256("a"*300)
    // reference so the multi-block path is still exercised without an
    // exclusion. The million-byte known-answer test runs on all normal targets.
    #[cfg(miri)]
    {
        let short = [b'a'; 300];
        hash.update(&short)?;
        let digest = hash.digest()?;
        assert_eq!(
            digest,
            [
                0x8A, 0x57, 0x20, 0xB2, 0xCA, 0x0C, 0xAE, 0x7B, 0x89, 0xAD, 0x39, 0x9C, 0x5D, 0xAA,
                0xB2, 0x2C, 0x29, 0xF5, 0xC7, 0x2B, 0xCF, 0x30, 0xAB, 0x81, 0xE8, 0x07, 0xD9, 0xBD,
                0xA9, 0x5B, 0x45, 0x80,
            ]
        );
    }
    Ok(())
}

// REQ: PQC-ALG-006
#[test]
fn kernel_seam_matches_default_sponge_and_permutation() -> Result<()> {
    let mut default = KeccakSponge::new(136, 0x06)?;
    let mut custom = KeccakSponge::new_with_kernel(PortableKeccakKernel::new(), 136, 0x06)?;
    default.absorb(b"kernel seam")?;
    custom.absorb(b"kernel seam")?;
    default.finalize()?;
    custom.finalize()?;
    let mut first = [0_u8; 32];
    let mut second = [0_u8; 32];
    default.squeeze(&mut first)?;
    custom.squeeze(&mut second)?;
    assert_eq!(first, second);

    let kernel = PortableKeccakKernel::new();
    let states = [
        core::array::from_fn(|index| u64::try_from(index).unwrap_or(0)),
        [u64::MAX; 25],
        [0x0123_4567_89AB_CDEF_u64; 25],
        [1_u64; 25],
    ];
    let mut expected = states;
    for state in expected.iter_mut() {
        keccak_f1600(state);
    }
    let mut paired = states;
    for pair in paired.as_chunks_mut::<2>().0 {
        let [first, second] = pair;
        kernel.permute_x2([first, second])?;
    }
    assert_eq!(paired, expected);
    let mut quad = states;
    for group in quad.as_chunks_mut::<4>().0 {
        let [first, second, third, fourth] = group;
        kernel.permute_x4([first, second, third, fourth])?;
    }
    assert_eq!(quad, expected);
    Ok(())
}
