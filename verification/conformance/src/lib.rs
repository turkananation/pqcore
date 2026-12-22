//! Cross-repository conformance for the PQCore software stack.
//!
//! This crate is deliberately outside the root workspace: it depends on the
//! `pqverify`, `pqforge_hal` and `pqfoundry` checkouts next to `pqcore` and
//! exists to catch ABI or protocol drift between repositories. It is
//! conformance evidence only - not validation, not certification, and every
//! registry row stays `draft`.
//!
//! It checks three contracts:
//!
//! - every repository's C ABI version function reports the same version;
//! - the wire/frame protocol constants agree with that ABI version;
//! - all four public C headers compile together in one translation unit.

// The extern declarations below are the only references to these crates at
// link time, so name them here to keep Cargo from eliding them as unused
// dependencies. The `_` imports add no items to this crate's API.
#[allow(unused_imports)]
mod linkage {
    use pqcore_abi as _;
    use pqcore_ffi as _;
    use pqforge_hal_ffi as _;
    use pqfoundry_ffi as _;
    use pqfoundry_wire as _;
    use pqverify_core as _;
    use pqverify_ffi as _;
}

// The C ABI version functions of the four repositories. They are used by the
// test target; the library target declares them so `cargo test` links one
// binary that contains all four.
#[allow(dead_code)]
unsafe extern "C" {
    fn pqcore_abi_version() -> u32;
    fn pqverify_abi_version() -> u32;
    fn pqforge_hal_abi_version() -> u32;
    fn pqfoundry_abi_version() -> u32;
}

#[cfg(test)]
mod tests {
    use super::*;

    const SHARED_ABI_VERSION: u32 = 1;

    #[test]
    fn every_repository_reports_the_same_c_abi_version() {
        let versions = unsafe {
            [
                pqcore_abi_version(),
                pqverify_abi_version(),
                pqforge_hal_abi_version(),
                pqfoundry_abi_version(),
            ]
        };
        assert_eq!(
            versions,
            [SHARED_ABI_VERSION; 4],
            "PQCore, PQVerify, PQForge HAL and PQFoundry must agree on the C ABI version"
        );
    }

    #[test]
    fn protocol_constants_agree_with_the_shared_abi() {
        assert_eq!(pqcore_abi::ABI_VERSION, SHARED_ABI_VERSION);
        assert_eq!(
            u32::from(pqverify_core::frame::PROTOCOL_VERSION),
            SHARED_ABI_VERSION
        );
        assert_eq!(
            u32::from(pqfoundry_wire::frame::FRAME_VERSION),
            SHARED_ABI_VERSION
        );
    }

    #[test]
    fn public_headers_compile_together() {
        assert!(
            cfg!(conformance_headers_ok),
            "build.rs must compile the four public headers in one translation unit"
        );
    }
}
