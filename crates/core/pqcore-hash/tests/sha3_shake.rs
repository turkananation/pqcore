//! SHA-3 and SHAKE black-box tests (FIPS 202).

use pqcore_hash::{
    SHA3_224_RATE, SHA3_256_RATE, SHA3_384_RATE, SHA3_512_RATE, SHAKE128_RATE, SHAKE256_RATE,
    Sha3_224, Sha3_256, Sha3_384, Sha3_512, Shake128, Shake256, named_rate,
};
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
fn sha3_224_and_384_match_known_answers() -> Result<()> {
    let mut sha224 = Sha3_224::new()?;
    sha224.update(&[])?;
    assert_eq!(
        sha224.digest()?,
        hex::<28>("6b4e03423667dbb73b6e15454f0eb1abd4597f9a1b078e3f5b5a6bc7")
    );
    let mut sha224 = Sha3_224::new()?;
    sha224.update(b"abc")?;
    assert_eq!(
        sha224.digest()?,
        hex::<28>("e642824c3f8cf24ad09234ee7d3c766fc9a3a5168d0c94ad73b46fdf")
    );
    let mut sha384 = Sha3_384::new()?;
    sha384.update(&[])?;
    assert_eq!(
        sha384.digest()?,
        hex::<48>(
            "0c63a75b845e4f7d01107d852e4c2485c51a50aaaa94fc61995e71bbee983a2a\
             c3713831264adb47fb6bd1e058d5f004"
        )
    );
    let mut sha384 = Sha3_384::new()?;
    sha384.update(b"abc")?;
    assert_eq!(
        sha384.digest()?,
        hex::<48>(
            "ec01498288516fc926459f58e2c6ad8df9b473cb0fc08c2596da7cf0e49be4b2\
             98d88cea927ac7f539f1edf228376d25"
        )
    );
    Ok(())
}

// REQ: PQC-ALG-006
#[test]
fn sha3_256_and_512_match_known_answers() -> Result<()> {
    let mut sha256 = Sha3_256::new()?;
    sha256.update(&[])?;
    assert_eq!(
        sha256.digest()?,
        hex::<32>("a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a")
    );
    let mut sha256 = Sha3_256::new()?;
    sha256.update(b"abc")?;
    assert_eq!(
        sha256.digest()?,
        hex::<32>("3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532")
    );
    let mut sha512 = Sha3_512::new()?;
    sha512.update(&[])?;
    assert_eq!(
        sha512.digest()?,
        hex::<64>(
            "a69f73cca23a9ac5c8b567dc185a756e97c982164fe25859e0d1dcc1475c80a6\
             15b2123af1f5f94c11e3e9402c3ac558f500199d95b6d3e301758586281dcd26"
        )
    );
    let mut sha512 = Sha3_512::new()?;
    sha512.update(b"abc")?;
    assert_eq!(
        sha512.digest()?,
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
    let mut out = [0_u8; 32];
    shake128.squeeze(&mut out)?;
    assert_eq!(
        out,
        hex::<32>("7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26")
    );
    let mut shake256 = Shake256::new()?;
    shake256.update(&[])?;
    let mut out = [0_u8; 32];
    shake256.squeeze(&mut out)?;
    assert_eq!(
        out,
        hex::<32>("46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762f")
    );
    let mut shake128 = Shake128::new()?;
    shake128.update(b"abc")?;
    let mut out = [0_u8; 64];
    shake128.squeeze(&mut out)?;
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
fn incremental_squeeze_concatenates_across_block_boundaries() -> Result<()> {
    // Under Miri the outputs still cross the SHAKE128 and SHAKE256 rate
    // boundaries, but are shortened to keep interpreted permutation count
    // bounded; the full 512/600-byte shapes run on normal targets.
    #[cfg(not(miri))]
    let (len128, chunks): (usize, &[usize]) = (512, &[1, 0, 7, 160, 168, 2, 174]);
    #[cfg(miri)]
    let (len128, chunks): (usize, &[usize]) = (200, &[1, 0, 7, 97, 95]);
    let mut full128 = Shake128::new()?;
    full128.update(b"abc")?;
    let mut expected128 = [0_u8; 512];
    let expected128 = expected128
        .get_mut(..len128)
        .ok_or(pqcore_types::Error::internal(0x0702))?;
    full128.squeeze(expected128)?;

    let mut reader = Shake128::new()?;
    reader.update(b"abc")?;
    let mut reader = reader.finalize()?;
    let mut chunked = [0_u8; 512];
    let chunked = chunked
        .get_mut(..len128)
        .ok_or(pqcore_types::Error::internal(0x0701))?;
    let mut offset = 0_usize;
    for size in chunks.iter().copied() {
        let end = offset.wrapping_add(size);
        let destination = chunked
            .get_mut(offset..end)
            .ok_or(pqcore_types::Error::internal(0x0701))?;
        reader.squeeze(destination)?;
        offset = end;
    }
    assert_eq!(offset, len128);
    assert_eq!(&*chunked, &*expected128);

    #[cfg(not(miri))]
    const LEN256: usize = 600;
    #[cfg(miri)]
    const LEN256: usize = 150;
    let mut full256 = Shake256::new()?;
    full256.update(b"abc")?;
    let mut expected256 = [0_u8; 600];
    let expected256 = expected256
        .get_mut(..LEN256)
        .ok_or(pqcore_types::Error::internal(0x0703))?;
    full256.squeeze(expected256)?;
    let mut reader = Shake256::new()?;
    reader.update(b"abc")?;
    let mut reader = reader.finalize()?;
    let mut chunked = [0_u8; 600];
    let chunked = chunked
        .get_mut(..LEN256)
        .ok_or(pqcore_types::Error::internal(0x0704))?;
    for (index, destination) in chunked.chunks_mut(37).enumerate() {
        if index == 3 {
            reader.squeeze(&mut [])?;
        }
        reader.squeeze(destination)?;
    }
    assert_eq!(&*chunked, &*expected256);
    Ok(())
}

// REQ: PQC-ALG-006
#[test]
fn chunked_absorb_matches_one_shot_for_all_variants() -> Result<()> {
    // Under Miri one short single-block input and one chunk size cover every
    // variant; the multi-block/chunk-size matrix runs on normal targets.
    #[cfg(not(miri))]
    let input: [u8; 600] =
        core::array::from_fn(|index| u8::try_from(index.wrapping_rem(251)).unwrap_or_default());
    #[cfg(miri)]
    let input: [u8; 40] =
        core::array::from_fn(|index| u8::try_from(index.wrapping_rem(251)).unwrap_or_default());
    #[cfg(not(miri))]
    let chunk_sizes = [1_usize, 7, 71, 103, 135, 136, 143, 168, 200];
    #[cfg(miri)]
    let chunk_sizes = [7_usize];
    for chunk_size in chunk_sizes {
        let mut one = Sha3_224::new()?;
        one.update(&input)?;
        let expected = one.digest()?;
        let mut chunked = Sha3_224::new()?;
        for chunk in input.chunks(chunk_size) {
            chunked.update(chunk)?;
        }
        assert_eq!(chunked.digest()?, expected);

        let mut one = Sha3_384::new()?;
        one.update(&input)?;
        let expected = one.digest()?;
        let mut chunked = Sha3_384::new()?;
        for chunk in input.chunks(chunk_size) {
            chunked.update(chunk)?;
        }
        assert_eq!(chunked.digest()?, expected);

        let mut one = Shake128::new()?;
        one.update(&input)?;
        let mut expected = [0_u8; 200];
        #[cfg(miri)]
        let expected_len = 32;
        #[cfg(not(miri))]
        let expected_len = expected.len();
        one.squeeze(expected.get_mut(..expected_len).unwrap_or_default())?;
        let mut chunked = Shake128::new()?;
        for chunk in input.chunks(chunk_size) {
            chunked.update(chunk)?;
        }
        let mut actual = [0_u8; 200];
        chunked.squeeze(actual.get_mut(..expected_len).unwrap_or_default())?;
        assert_eq!(actual.get(..expected_len), expected.get(..expected_len));

        let mut one = Shake256::new()?;
        one.update(&input)?;
        let mut expected = [0_u8; 400];
        #[cfg(miri)]
        let expected_len = 64;
        #[cfg(not(miri))]
        let expected_len = expected.len();
        one.squeeze(expected.get_mut(..expected_len).unwrap_or_default())?;
        let mut chunked = Shake256::new()?;
        for chunk in input.chunks(chunk_size) {
            chunked.update(chunk)?;
        }
        let mut actual = [0_u8; 400];
        chunked.squeeze(actual.get_mut(..expected_len).unwrap_or_default())?;
        assert_eq!(actual.get(..expected_len), expected.get(..expected_len));
    }
    Ok(())
}

// REQ: PQC-ALG-006
#[test]
fn rates_and_traits_are_pinned() -> Result<()> {
    assert_eq!(SHA3_224_RATE, 144);
    assert_eq!(SHA3_256_RATE, 136);
    assert_eq!(SHA3_384_RATE, 104);
    assert_eq!(SHA3_512_RATE, 72);
    assert_eq!(SHAKE128_RATE, 168);
    assert_eq!(SHAKE256_RATE, 136);
    assert_eq!(named_rate("SHA3-224"), Some(144));
    assert_eq!(named_rate("SHAKE256"), Some(136));
    assert_eq!(named_rate("KMAC128"), None);

    let mut digest224 = [0_u8; 28];
    Sha3_224::hash(b"abc", &mut digest224)?;
    let mut digest384 = [0_u8; 48];
    Sha3_384::hash(b"abc", &mut digest384)?;
    assert!(Sha3_224::hash(b"abc", &mut [0_u8; 27]).is_err());
    assert!(Sha3_384::hash(b"abc", &mut [0_u8; 49]).is_err());
    assert!(Sha3_256::hash(b"abc", &mut [0_u8; 33]).is_err());
    assert!(Sha3_512::hash(b"abc", &mut [0_u8; 65]).is_err());

    let mut output = [0_u8; 16];
    <Shake128 as Xof>::squeeze(b"abc", &mut output)?;
    let mut empty: [u8; 0] = [];
    assert!(<Shake128 as Xof>::squeeze(b"abc", &mut empty).is_err());
    assert!(<Shake256 as Xof>::squeeze(b"abc", &mut empty).is_err());
    Ok(())
}
