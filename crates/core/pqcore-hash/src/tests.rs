//! Known-answer and property tests for the hash layer.

use crate::hmac::{hmac_sha256, hmac_sha512, verify_hmac_sha256, verify_hmac_sha512};
use crate::keccak::{KeccakSponge, Sha3_256, Sha3_512, Shake128, Shake256};
use crate::sha2::{Sha256, Sha512};
use pqcore_types::Result;
use pqcore_types::traits::{Hash, Xof};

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
fn sha3_matches_known_answers() -> Result<()> {
    let mut empty = Sha3_256::new()?;
    empty.update(&[])?;
    assert_eq!(
        empty.digest()?,
        hex::<32>("a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a")
    );

    let mut abc = Sha3_256::new()?;
    abc.update(b"abc")?;
    assert_eq!(
        abc.digest()?,
        hex::<32>("3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532")
    );

    let mut abc512 = Sha3_512::new()?;
    abc512.update(b"abc")?;
    assert_eq!(
        abc512.digest()?,
        hex::<64>(
            "b751850b1a57168a5693cd924b6b096e08f621827444f70d884f5d0240d2712e\
             10e116e9192af3c91a7ec57647e3934057340b4cf408d5a56592f8274eec53f0"
        )
    );
    Ok(())
}

// REQ: PQC-ALG-006
#[test]
fn shake_matches_known_answers() -> Result<()> {
    let mut shake128 = Shake128::new()?;
    shake128.update(&[])?;
    let mut out128 = [0_u8; 32];
    shake128.squeeze(&mut out128)?;
    assert_eq!(
        out128,
        hex::<32>("7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26")
    );

    let mut shake256 = Shake256::new()?;
    shake256.update(&[])?;
    let mut out256 = [0_u8; 32];
    shake256.squeeze(&mut out256)?;
    assert_eq!(
        out256,
        hex::<32>("46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762f")
    );

    let mut abc = Shake128::new()?;
    abc.update(b"abc")?;
    let mut out = [0_u8; 64];
    abc.squeeze(&mut out)?;
    assert_eq!(
        out,
        hex::<64>(
            "5881092dd818bf5cf8a3ddb793fbcba74097d5c526a6d35f97b83351940f2cc8\
             44c50af32acd3f2cdd066568706f509bc1bdde58295dae3f891a9a0fca578378"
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
    let input: [u8; 300] =
        core::array::from_fn(|index| u8::try_from(index.wrapping_rem(251)).unwrap_or_default());

    let mut one_shot = Sha256::new();
    one_shot.update(&input)?;
    let expected = one_shot.digest()?;
    let mut chunked = Sha256::new();
    for chunk in input.chunks(7) {
        chunked.update(chunk)?;
    }
    assert_eq!(chunked.digest()?, expected);

    let mut one_shot = Sha512::new();
    one_shot.update(&input)?;
    let expected = one_shot.digest()?;
    let mut chunked = Sha512::new();
    for chunk in input.chunks(13) {
        chunked.update(chunk)?;
    }
    assert_eq!(chunked.digest()?, expected);

    let mut one = Shake256::new()?;
    one.update(&input)?;
    let mut one_out = [0_u8; 200];
    one.squeeze(&mut one_out)?;
    let mut chunked = Shake256::new()?;
    for chunk in input.chunks(11) {
        chunked.update(chunk)?;
    }
    let mut chunked_out = [0_u8; 200];
    chunked.squeeze(&mut chunked_out)?;
    assert_eq!(chunked_out, one_out);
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
    assert!(Sha3_256::hash(b"abc", &mut [0_u8; 33]).is_err());

    let mut output = [0_u8; 16];
    <Shake128 as Xof>::squeeze(b"abc", &mut output)?;
    let mut empty: [u8; 0] = [];
    assert!(<Shake128 as Xof>::squeeze(b"abc", &mut empty).is_err());
    Ok(())
}

// REQ: PQC-ALG-006
#[test]
fn sponge_rejects_invalid_rates_and_ordering() -> Result<()> {
    assert!(KeccakSponge::new(0, 0x06).is_err());
    assert!(KeccakSponge::new(9, 0x06).is_err());
    assert!(KeccakSponge::new(201, 0x06).is_err());

    let mut sponge = KeccakSponge::new(136, 0x06)?;
    assert!(sponge.squeeze(&mut [0_u8; 1]).is_err());
    sponge.absorb(b"data")?;
    sponge.finalize()?;
    assert!(sponge.absorb(b"more").is_err());
    assert!(sponge.finalize().is_err());
    sponge.squeeze(&mut [0_u8; 1])?;
    Ok(())
}
