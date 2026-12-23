//! Concurrency contract: each module handle has its own mutex, so concurrent
//! reads of one handle are serialized while different handles can proceed in
//! parallel. Concurrent reads of one handle must all succeed.

use std::thread;

use pqcore_ffi::ffi::{pqcore_module_create, pqcore_module_destroy, pqcore_module_state};
use pqcore_ffi::types::{PQCORE_STATE_UNINITIALIZED, PqcoreModule};

// REQ: PQC-PORT-007
#[test]
fn concurrent_state_reads_are_serialized() {
    let mut handle: PqcoreModule = 0;
    // SAFETY: `handle` is a live stack value valid for one write.
    assert!(unsafe { pqcore_module_create(&mut handle) }.is_ok());
    assert_ne!(handle, 0);

    let mut workers = Vec::new();
    for _ in 0..8 {
        workers.push(thread::spawn(move || {
            for _ in 0..100 {
                let mut state = 0xFF;
                // SAFETY: `state` is a live stack value valid for one write.
                let error = unsafe { pqcore_module_state(handle, &mut state) };
                assert!(error.is_ok());
                assert_eq!(state, PQCORE_STATE_UNINITIALIZED);
            }
        }));
    }
    for worker in workers {
        assert!(worker.join().is_ok(), "a worker panicked");
    }

    assert!(pqcore_module_destroy(handle).is_ok());
}
