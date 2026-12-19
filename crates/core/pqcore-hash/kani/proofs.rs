//! Kani harnesses for sponge configuration and indexing invariants.

use crate::keccak::{
    KeccakSponge, MAX_RATE_BYTES, STATE_LANES, advance_squeeze_position, named_rate,
    padding_positions, squeeze_position,
};

// REQ: PQC-VER-001
#[kani::proof]
fn accepted_sponge_rates_are_bounded_and_aligned() {
    let rate: usize = kani::any();
    let domain: u8 = kani::any();
    if let Ok(sponge) = KeccakSponge::new(rate, domain) {
        assert!(rate > 0);
        assert!(rate <= MAX_RATE_BYTES);
        assert!(rate.is_multiple_of(8));
        assert!(sponge.rate() == rate);
        assert!(sponge.position() == 0);
        assert!(!sponge.is_squeezing());
    }
}

// REQ: PQC-VER-001
#[kani::proof]
fn padding_positions_stay_within_the_rate() {
    let rate: usize = kani::any();
    let position: usize = kani::any();
    if let Some((suffix, final_bit)) = padding_positions(position, rate) {
        assert!(rate > 0);
        assert!(rate <= MAX_RATE_BYTES);
        assert!(rate.is_multiple_of(8));
        assert!(position < rate);
        assert!(suffix == position);
        assert!(final_bit == rate.wrapping_sub(1));
        assert!(suffix < rate);
        assert!(final_bit < rate);
        assert!(suffix.wrapping_div(8) < STATE_LANES);
        assert!(final_bit.wrapping_div(8) < STATE_LANES);
    }
}

// REQ: PQC-VER-001
#[kani::proof]
fn squeeze_positions_stay_in_range() {
    let rate: usize = kani::any();
    let position: usize = kani::any();
    if let Some(current) = squeeze_position(position, rate) {
        assert!(current < rate);
        assert!(current < MAX_RATE_BYTES);
        assert!(current.wrapping_div(8) < STATE_LANES);
        assert!(rate <= MAX_RATE_BYTES);
        let next = advance_squeeze_position(current, rate);
        assert!(next == Some(current.wrapping_add(1)));
        if let Some(value) = next {
            assert!(value <= rate);
            assert!(value > current);
        }
    }
    if advance_squeeze_position(position, rate).is_some() {
        assert!(squeeze_position(position, rate).is_some());
    }
}

// REQ: PQC-VER-001
#[kani::proof]
fn named_rates_are_always_usable() {
    let names = [
        "SHA3-224", "SHA3-256", "SHA3-384", "SHA3-512", "SHAKE128", "SHAKE256",
    ];
    for name in names {
        if let Some(rate) = named_rate(name) {
            assert!(rate > 0);
            assert!(rate <= MAX_RATE_BYTES);
            assert!(rate.is_multiple_of(8));
        } else {
            assert!(false);
        }
    }
}

// REQ: PQC-VER-001
#[kani::proof]
fn unknown_names_have_no_rate() {
    let unknown = [
        "",
        "sha3-256",
        "SHA3-257",
        "SHA3-256 ",
        "SHAKE512",
        "ML-KEM-768",
    ];
    for name in unknown {
        assert!(named_rate(name).is_none());
    }
}

// REQ: PQC-VER-001
#[kani::proof]
fn invalid_rates_are_rejected() {
    let rate: usize = kani::any();
    let domain: u8 = kani::any();
    if rate == 0 || rate > MAX_RATE_BYTES || !rate.is_multiple_of(8) {
        assert!(KeccakSponge::new(rate, domain).is_err());
    }
}
