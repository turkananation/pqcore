# Cross-repository conformance

This standalone workspace checks that the five repositories in the PQCore
stack agree on their C ABI, wire-protocol and firmware image constants, and
that the four public C headers can be included together:

| Repository | Linked against | Contract checked |
| --- | --- | --- |
| `pqcore` | `pqcore-ffi`, `pqcore-abi`, `pqcore-hash` | `pqcore_abi_version()`, `ABI_VERSION`, SHA3-256 |
| `pqverify` | `pqverify-ffi`, `pqverify-core` | `pqverify_abi_version()`, `PROTOCOL_VERSION`, transcript digest |
| `pqforge_hal` | `pqforge-hal-ffi`, `pqforge-hal-core` | `pqforge_hal_abi_version()`, accelerator capabilities |
| `pqfoundry` | `pqfoundry-ffi`, `pqfoundry-wire`, `pqfoundry-image` | `pqfoundry_abi_version()`, `FRAME_VERSION`, PQFW image header |
| `pqfirmware` | C++ `pqfw/boot/image_header.hpp` | PQFW image header constants (compiled by `build.rs`) |

The four peer repositories must be checked out as siblings of `pqcore`:

```text
Projects/Rust/
├── pqcore/
├── pqverify/
├── pqforge_hal/
├── pqfoundry/
└── pqfirmware/
```

`pqfirmware` is only read for its public C++ headers. `build.rs` compiles
`c/pqfw_image_header.cpp` against them with the host C++ compiler (`CXX`,
default `c++`), archives the constant exports and links them into the test
binary.

Run the checks with:

```bash
cargo test --release --manifest-path verification/conformance/Cargo.toml
cargo fmt --manifest-path verification/conformance/Cargo.toml -- --check
```

CI pins the peer commits in `.github/workflows/conformance.yml`.

## Result

Checked on 2026-12-23 with Rust 1.100.0 and g++ 13.3.0 on x86-64 Linux:

| Command | Result |
| --- | --- |
| `cargo test --release --manifest-path verification/conformance/Cargo.toml` | 6 passed, 0 failed (plus 0 doc-tests) |
| `cargo fmt --manifest-path verification/conformance/Cargo.toml -- --check` | clean |

The six tests are:

| Test | Drift it catches |
| --- | --- |
| `every_repository_reports_the_same_c_abi_version` | one repository bumps its C ABI version alone |
| `protocol_constants_agree_with_the_shared_abi` | `PROTOCOL_VERSION` or `FRAME_VERSION` diverges from `ABI_VERSION` |
| `public_headers_compile_together` | a macro, typedef or enum collision between the C headers |
| `firmware_image_format_agrees_with_pqfoundry_image` | PQFirmware and `pqfoundry-image` disagree on PQFW magic, version, field offsets, algorithm ids, CRC or the `SIG1` descriptor layout |
| `transcript_digest_agrees_with_a_manual_pqcore_hash_chain` | the transcript domain tag, frame encoding or chaining changes in `pqverify` or `pqcore` |
| `accelerator_capabilities_agree_with_the_shared_abi` | `pqforge_hal` capabilities stop reporting the shared ABI version or a family bit |

This is conformance evidence only. It is not validation, certification, or a
FIPS 140-3 claim, and no registry row changes because of it.
