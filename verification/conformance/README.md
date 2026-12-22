# Cross-repository conformance

This standalone workspace checks that the four repositories in the PQCore
stack agree on their C ABI and wire-protocol constants, and that their public C
headers can be included together:

| Repository | Crate linked | Contract checked |
| --- | --- | --- |
| `pqcore` | `pqcore-ffi`, `pqcore-abi` | `pqcore_abi_version()`, `ABI_VERSION` |
| `pqverify` | `pqverify-ffi`, `pqverify-core` | `pqverify_abi_version()`, `PROTOCOL_VERSION` |
| `pqforge_hal` | `pqforge-hal-ffi` | `pqforge_hal_abi_version()` |
| `pqfoundry` | `pqfoundry-ffi`, `pqfoundry-wire` | `pqfoundry_abi_version()`, `FRAME_VERSION` |

The three peer repositories must be checked out as siblings of `pqcore`:

```text
Projects/Rust/
├── pqcore/
├── pqverify/
├── pqforge_hal/
└── pqfoundry/
```

Run it with:

```bash
cargo test --release --manifest-path verification/conformance/Cargo.toml
```

CI pins the peer commits in `.github/workflows/conformance.yml`.

This is conformance evidence only. It is not validation, certification, or a
FIPS 140-3 claim, and no registry row changes because of it.
