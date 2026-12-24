# Native platform packaging

Build, install, and verification assets for the PQCore C ABI and platform
adapters. The design rationale lives in `docs/planning/PLATFORMS.md`; this
directory is the implementation. Nothing here is validation evidence: a build
is not an execution, an emulator is not a device, and no entropy claim is made
about a physical source.

## What was verified where (2026-12-21, x86_64 Linux)

| Platform | Artifact | Status here |
| --- | --- | --- |
| Linux x86_64 glibc | `.a`, `.so.1`, header, `.pc`, CMake config | **Executed**: C smoke static + shared, pkg-config, CMake consumer, layout asserts, export/ABI checks |
| Linux x86_64 musl | static test binary | **Executed**: `cargo test --target x86_64-unknown-linux-musl` |
| Linux aarch64/riscv64/s390x/musl | `.a`/`.so` cross build | **Compile only** (`cargo check`); no qemu or foreign sysroot |
| Windows x86_64 MSVC/MinGW | `.lib`/`.a`, `.dll` | **Compile only** (`cargo check`); no Windows host |
| Windows ARM64 | `.lib`, `.dll` | **Compile only** (`cargo check`); needs ARM64 Windows |
| macOS arm64/x86_64 | universal `.a`, `.dylib` | **Compile only** (`cargo check`); no Apple SDK |
| iOS device/simulator | XCFramework `.a` | **Compile only**; needs macOS + Xcode |
| Android arm64/armv7/x86_64 | AAR `.so` | **Compile only**; needs NDK/emulator |
| Bare metal thumbv7em/riscv32imac | firmware ELF | **Built** (real link); no board/qemu run |
| wasm32-unknown-unknown | `.wasm` | **Executed** under Node: full C ABI roundtrip with WebCrypto host entropy |
| wasm32-wasip1 | `.wasm` | **Executed** under Node's WASI preview 1 |

A cross-compiled target is never described as supported beyond that row.

## Layout

```text
packaging/
  abi/                 C11 and C++17 layout asserts for the installed header
  baremetal/           standalone firmware examples (panic handlers, linker scripts)
  checks/              ABI/export, artifact naming, cross-target checks
  cmake/               pqcoreConfig.cmake template
  ios/                 module map and Swift wrapper source
  android/             JNI shim, Kotlin facade, manifest, AAR build
  linux/               install + installed-layout verification
  macos/               universal archive/dylib build
  pkgconfig/           pqcore.pc template
  wasm/                wasm build, Node harness, WebCrypto/Node entropy glue
  windows/             MSVC/MinGW staging and export diff
  reproducible.env     reproducible-build flags
  reproducible-build.sh
```

## CI artifacts

`.github/workflows/platforms.yml` uploads every real build output with
`actions/upload-artifact` (`if-no-files-found: error`, 14-day retention) and the
final `release-bundle` job re-uploads the set as `pqcore-release-bundle`
(30 days):

| Artifact | Contents |
| --- | --- |
| `pqcore-linux-x86_64` | installed prefix: `.a`, versioned `.so` with SONAME symlinks, header, `.pc`, CMake config, LICENSE, SBOM |
| `pqcore-windows-x86_64` | MSVC and MinGW staging trees: DLL, import/static library, header, `.pc`, CMake config, LICENSE |
| `pqcore-windows-arm64` | ARM64 DLL, import/static library, header, `.def`, LICENSE |
| `pqcore-macos-universal` | universal `.a` and `.1.dylib`, header, `.pc` |
| `pqcore-ios-xcframework` | `PQCore.xcframework` (device and simulator slices) |
| `pqcore-android-aar` | `pqcore-<version>-android.aar` |
| `pqcore-wasm32` | `pqcore_ffi.wasm` for wasm32-unknown-unknown and wasm32-wasip1, header |
| `pqcore-baremetal-thumbv7em`, `pqcore-baremetal-riscv32imac` | firmware ELF images |
| `pqcore-release-bundle` | all of the above plus repository LICENSE and SBOM |

`linux-cross` is compile-only and uploads nothing: it produces no
distributable binary.

## ABI and export rules

- ABI version 1 (`PQCORE_ABI_VERSION`), workspace version 0.1.0.
- Exactly the 75 functions declared in `include/pqcore.h` are exported. The
  canonical lists are `crates/ffi/pqcore-ffi/pqcore.map` (ELF names),
  `pqcore.def` (Windows), and `pqcore.symbols` (macOS, leading underscore).
- Rust's cdylib link already applies an anonymous ELF version script that
  hides every non-`#[no_mangle]` symbol. A second named script conflicts on
  GNU ld, so `pqcore.map` is the reviewable list checked against the binary,
  not a second link input. `packaging/checks/check-ffi-abi.sh` proves the
  binary exports exactly the header's 75 names and nothing else.
- `pqcore_error_t` and `pqcore_service_output_t` are 8 bytes aligned to 4;
  `pqcore_module_t` is 8 bytes aligned to 8. Asserted in Rust, C11, and C++17.
- Release FFI artifacts use `panic = "abort"`. The check reads the actual
  release cfg; `cargo test --release` intentionally unwinds in its harness.

## Linux install layout

`packaging/linux/install.sh` stages:

```text
$prefix/include/pqcore.h
$prefix/lib/libpqcore_ffi.a
$prefix/lib/libpqcore_ffi.so.1.0.0
$prefix/lib/libpqcore_ffi.so.1 -> libpqcore_ffi.so.1.0.0
$prefix/lib/libpqcore_ffi.so   -> libpqcore_ffi.so.1
$prefix/lib/pkgconfig/pqcore.pc
$prefix/lib/cmake/pqcore/pqcoreConfig.cmake
$prefix/share/doc/pqcore/{LICENSE,README.md,sbom/pqcore.spdx}
```

The shared library carries `SONAME libpqcore_ffi.so.1`, `BIND_NOW`, RELRO,
a non-executable stack, and no RPATH/RUNPATH.

## Reproducible builds

`packaging/reproducible.env` sets `CARGO_INCREMENTAL=0`, `SOURCE_DATE_EPOCH`,
`ZERO_AR_DATE=1`, and a `--remap-path-prefix`. `reproducible-build.sh` builds
twice in clean target directories and compares SHA-256 for both the static and
shared artifacts. PE (`/Brepro`) and Mach-O (`-no_uuid`) notes are in the env
file; only ELF is verified here.

## Running the local gate

```sh
packaging/checks/run-local.sh
```

`PQCORE_SKIP_REPRODUCIBLE=1` skips the two double-build checks when iterating.
