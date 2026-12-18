//! Kani harnesses for sponge configuration bounds.

use crate::keccak::{KeccakSponge, MAX_RATE_BYTES};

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
    }
}
