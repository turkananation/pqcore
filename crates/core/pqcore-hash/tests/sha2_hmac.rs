//! SHA-256/SHA-512 and HMAC black-box tests.

use pqcore_hash::{
    Sha224, Sha256, Sha384, Sha512, Sha512Trunc224, Sha512Trunc256, hmac_sha256, hmac_sha512,
    verify_hmac_sha256, verify_hmac_sha512,
};
use pqcore_types::Result;
use pqcore_types::traits::Hash;

fn nibble(byte: u8) -> u8 {
    match byte {
        b'0'..=b'9' => byte.wrapping_sub(b'0'),
        b'a'..=b'f' => byte.wrapping_sub(b'a').wrapping_add(10),
        b'A'..=b'F' => byte.wrapping_sub(b'A').wrapping_add(10),
        _ => 0,
    }
}

fn hex<const N: usize>(text: &str) -> [u8; N] {
    let mut out = [0_u8; N];
    for (slot, pair) in out.iter_mut().zip(text.as_bytes().chunks(2)) {
        if let [high, low] = pair {
            *slot = nibble(*high).wrapping_shl(4) | nibble(*low);
        }
    }
    out
}

// REQ: PQC-ALG-006
#[test]
fn sha256_matches_known_answers() -> Result<()> {
    let mut empty = Sha256::new();
    empty.update(&[])?;
    assert_eq!(
        empty.digest()?,
        hex::<32>("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
    );
    let mut abc = Sha256::new();
    abc.update(b"abc")?;
    assert_eq!(
        abc.digest()?,
        hex::<32>("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
    );
    Ok(())
}

// REQ: PQC-ALG-006
#[test]
fn sha512_matches_known_answers() -> Result<()> {
    let mut empty = Sha512::new();
    empty.update(&[])?;
    assert_eq!(
        empty.digest()?,
        hex::<64>(
            "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce\
             47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e"
        )
    );
    let mut abc = Sha512::new();
    abc.update(b"abc")?;
    assert_eq!(
        abc.digest()?,
        hex::<64>(
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a\
             2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
        )
    );
    Ok(())
}

// REQ: PQC-ALG-006
#[test]
fn hmac_matches_known_answers() -> Result<()> {
    let message = b"The quick brown fox jumps over the lazy dog";
    assert_eq!(
        hmac_sha256(b"key", message)?,
        hex::<32>("f7bc83f430538424b13298e6aa6fb143ef4d59a14946175997479dbc2d1a3cd8")
    );
    assert_eq!(
        hmac_sha512(b"key", message)?,
        hex::<64>(
            "b42af09057bac1e2d41708e48a902e09b5ff7f12ab428a4fe86653c73dd248fb\
             82f948a549f7b791a5b41915ee4d1ec3935357e4e2317250d0372afa2ebeeb3a"
        )
    );
    let tag = hmac_sha256(b"key", message)?;
    assert!(verify_hmac_sha256(b"key", message, &tag).is_ok());
    let mut wrong = tag;
    if let Some(first) = wrong.first_mut() {
        *first ^= 0xFF;
    }
    assert!(verify_hmac_sha256(b"key", message, &wrong).is_err());
    let tag = hmac_sha512(b"key", message)?;
    assert!(verify_hmac_sha512(b"key", message, &tag).is_ok());
    assert!(verify_hmac_sha512(b"key", message, &[]).is_err());
    Ok(())
}

// REQ: PQC-ALG-006
#[test]
fn chunked_updates_match_one_shot() -> Result<()> {
    // Under Miri one short-block input and one chunk size still exercise the
    // streaming path without the interpreted compression cost of every
    // boundary; normal targets cover the full matrix.
    #[cfg(not(miri))]
    let input: [u8; 300] =
        core::array::from_fn(|index| u8::try_from(index.wrapping_rem(251)).unwrap_or_default());
    #[cfg(miri)]
    let input: [u8; 40] =
        core::array::from_fn(|index| u8::try_from(index.wrapping_rem(251)).unwrap_or_default());
    #[cfg(not(miri))]
    let chunk_sizes = [1_usize, 7, 13, 64, 200];
    #[cfg(miri)]
    let chunk_sizes = [7_usize];
    for chunk_size in chunk_sizes {
        let mut one_shot = Sha256::new();
        one_shot.update(&input)?;
        let expected = one_shot.digest()?;
        let mut chunked = Sha256::new();
        for chunk in input.chunks(chunk_size) {
            chunked.update(chunk)?;
        }
        assert_eq!(chunked.digest()?, expected);

        let mut one_shot = Sha512::new();
        one_shot.update(&input)?;
        let expected = one_shot.digest()?;
        let mut chunked = Sha512::new();
        for chunk in input.chunks(chunk_size) {
            chunked.update(chunk)?;
        }
        assert_eq!(chunked.digest()?, expected);
    }
    Ok(())
}

// REQ: PQC-ALG-006
#[test]
fn trait_implementations_enforce_output_lengths() -> Result<()> {
    let mut digest = [0_u8; 32];
    Sha256::hash(b"abc", &mut digest)?;
    assert_eq!(
        digest,
        hex::<32>("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
    );
    assert!(Sha256::hash(b"abc", &mut [0_u8; 31]).is_err());
    assert!(Sha512::hash(b"abc", &mut [0_u8; 63]).is_err());
    Ok(())
}

// REQ: PQC-ALG-006
#[test]
fn sha224_and_sha384_match_known_answers() -> Result<()> {
    let mut abc224 = Sha224::new();
    abc224.update(b"abc")?;
    assert_eq!(
        abc224.digest()?,
        hex::<28>("23097d223405d8228642a477bda255b32aadbce4bda0b3f7e36c9da7")
    );
    let mut empty224 = Sha224::new();
    empty224.update(&[])?;
    assert_eq!(
        empty224.digest()?,
        hex::<28>("d14a028c2a3a2bc9476102bb288234c415a2b01f828ea62ac5b3e42f")
    );
    let mut abc384 = Sha384::new();
    abc384.update(b"abc")?;
    assert_eq!(
        abc384.digest()?,
        hex::<48>(
            "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed\
             8086072ba1e7cc2358baeca134c825a7"
        )
    );
    Ok(())
}

// REQ: PQC-ALG-006
#[test]
fn sha512_truncated_variants_match_known_answers() -> Result<()> {
    let mut abc224 = Sha512Trunc224::new();
    abc224.update(b"abc")?;
    assert_eq!(
        abc224.digest()?,
        hex::<28>("4634270f707b6a54daae7530460842e20e37ed265ceee9a43e8924aa")
    );
    let mut empty224 = Sha512Trunc224::new();
    empty224.update(&[])?;
    assert_eq!(
        empty224.digest()?,
        hex::<28>("6ed0dd02806fa89e25de060c19d3ac86cabb87d6a0ddd05c333b84f4")
    );
    let mut abc256 = Sha512Trunc256::new();
    abc256.update(b"abc")?;
    assert_eq!(
        abc256.digest()?,
        hex::<32>("53048e2681941ef99b2e29b76b4c7dabe4c2d0c634fc6d46e0e2f13107e7af23")
    );
    let mut empty256 = Sha512Trunc256::new();
    empty256.update(&[])?;
    assert_eq!(
        empty256.digest()?,
        hex::<32>("c672b8d1ef56ed28ab87c3622c5114069bdd3ad7b8f9737498d0c01ecef0967a")
    );
    Ok(())
}

// REQ: PQC-ALG-006
#[test]
fn chunked_updates_match_one_shot_for_every_sha2_variant() -> Result<()> {
    #[cfg(not(miri))]
    let input: [u8; 300] =
        core::array::from_fn(|index| u8::try_from(index.wrapping_rem(251)).unwrap_or_default());
    #[cfg(miri)]
    let input: [u8; 40] =
        core::array::from_fn(|index| u8::try_from(index.wrapping_rem(251)).unwrap_or_default());
    #[cfg(not(miri))]
    let chunk_sizes = [1_usize, 7, 64, 200];
    #[cfg(miri)]
    let chunk_sizes = [7_usize];
    for chunk_size in chunk_sizes {
        let mut one_shot = Sha224::new();
        one_shot.update(&input)?;
        let expected224 = one_shot.digest()?;
        let mut chunked = Sha224::new();
        for chunk in input.chunks(chunk_size) {
            chunked.update(chunk)?;
        }
        assert_eq!(chunked.digest()?, expected224);

        let mut one_shot = Sha384::new();
        one_shot.update(&input)?;
        let expected384 = one_shot.digest()?;
        let mut chunked = Sha384::new();
        for chunk in input.chunks(chunk_size) {
            chunked.update(chunk)?;
        }
        assert_eq!(chunked.digest()?, expected384);

        let mut one_shot = Sha512Trunc256::new();
        one_shot.update(&input)?;
        let expected512 = one_shot.digest()?;
        let mut chunked = Sha512Trunc256::new();
        for chunk in input.chunks(chunk_size) {
            chunked.update(chunk)?;
        }
        assert_eq!(chunked.digest()?, expected512);
    }
    Ok(())
}
