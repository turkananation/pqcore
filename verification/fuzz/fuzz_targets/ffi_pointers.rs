#![no_main]

// REQ: PQC-VER-002

use libfuzzer_sys::fuzz_target;
use pqcore_ffi::ffi::{
    pqcore_module_create, pqcore_module_destroy, pqcore_module_sha256, pqcore_module_state,
};
use pqcore_ffi::types::{PqcoreModule, PqcoreServiceOutput};

fn handle(data: &[u8]) -> u64 {
    match data.get(..8) {
        Some([a, b, c, d, e, f, g, h]) => u64::from_le_bytes([*a, *b, *c, *d, *e, *f, *g, *h]),
        _ => 0,
    }
}

fuzz_target!(|data: &[u8]| {
    let arbitrary = handle(data);
    let mut state = 0_u8;
    // SAFETY: `state` is a live stack value valid for one write; an arbitrary
    // handle must be rejected without dereferencing anything.
    let _ = unsafe { pqcore_module_state(arbitrary, &mut state) };

    let mut created: PqcoreModule = 0;
    // SAFETY: `created` is a live stack value valid for one write.
    if unsafe { pqcore_module_create(&mut created) }.is_ok() {
        let mut digest = [0_u8; 32];
        let mut service = PqcoreServiceOutput {
            indicator: 0,
            reserved: [0; 3],
            written: 0,
        };
        // SAFETY: the handle was created above; the pointers reference live
        // stack values, and `data` is a valid input slice.
        let _ = unsafe {
            pqcore_module_sha256(
                created,
                data.as_ptr(),
                u32::try_from(data.len()).unwrap_or(u32::MAX),
                digest.as_mut_ptr(),
                &mut service,
            )
        };
        let _ = pqcore_module_destroy(created);
    }
});
