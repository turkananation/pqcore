# Native platform integration plan

Status: **planning only.** This document changes no code, no Cargo file, no
registry row, and no other document except its index entry. It plans how the
already-built binaries and libraries would be packaged and integrated into
native platforms. No platform artifact exists, no cross-compiled target is
executed, and no validation, certification, security, entropy-quality, or
store-approval claim is made. PQCore is designed to be submitted for FIPS
140-3 validation; it is not validated, certified, or compliant.

| Field | Value |
| --- | --- |
| Plan | Native integration of built binaries/libraries |
| Requirements served | `PQC-PORT-001..007` (see `PQCORE_SCAFFOLD.md`) |
| Artifacts in scope | `pqcore-ffi` C ABI, `pqcore-platform-{std,wasm,baremetal}`, `pqcore-entropy` |
| Boundary | `pqcore-module` stays the cryptographic boundary; adapters and FFI sit around it |
| C ABI version | `PQCORE_ABI_VERSION = 1` |
| Workspace version | `0.1.0` |
| Plan date | 2026-12-21 |

## 1. Scope and non-goals

### Scope

Plan packaging, entropy wiring, headers, linking, testing, and release
engineering for the built PQCore libraries on:

- Linux (glibc and musl; x86_64, aarch64, riscv64, s390x);
- Windows (MSVC and MinGW);
- macOS (arm64 and x86_64, universal);
- iOS (device and simulator);
- Android (arm64-v8a, armeabi-v7a, x86_64);
- bare metal (`thumbv7em-none-eabihf`, `riscv32imac-unknown-none-elf`);
- WebAssembly (`wasm32-unknown-unknown`, WASI preview 1).

The plan follows the crates that already exist: `pqcore-ffi` for the C ABI,
`pqcore-platform-std` for Unix hosts, `pqcore-platform-wasm` for wasm hosts,
`pqcore-platform-baremetal` for boards, and `pqcore-entropy` for health-tested
and conditioned entropy sources.

### Non-goals

- No change to `pqcore-module`, the boundary crates, or their APIs.
- No new algorithm, registry row, or promotion decision.
- No FIPS 140-3 validation, no CMVP submission, no platform affirmation, and
  no claim that any platform is an approved operational environment.
- No NIST SP 800-90B entropy assessment and no claim about any physical
  entropy source.
- No signed, notarized, or store-submitted artifact; no release.
- No claim that a cross-compiled artifact runs, or that an emulator result
  equals a device result.
- No 32-bit Windows support. On 32-bit x86, `uint64_t` alignment differs
  between MSVC (8) and the System V ABI (4); excluding 32-bit Windows avoids
  that class of divergence. 32-bit armv7 Android is still in scope because
  AAPCS agrees on 8-byte `uint64_t` alignment.
- No mobile application, UI, or full product: only library integration.

### Platform matrix at a glance

| Family | Planned targets | Planned artifact | Entropy source of record | Strongest execution evidence planned |
| --- | --- | --- | --- | --- |
| Linux | `x86_64`, `aarch64`, `riscv64gc`, `s390x` (glibc/musl) | `.a` + `.so` | `/dev/urandom` or `getrandom` callback | Native x86_64; qemu for the rest |
| Windows | `x86_64-pc-windows-msvc`, `aarch64-pc-windows-msvc`, `x86_64-pc-windows-gnu` | `.lib`/`.dll` | `BCryptGenRandom` | Windows runner; ARM64 device |
| macOS | `aarch64-apple-darwin`, `x86_64-apple-darwin` | Universal `.a`/`.dylib` | `/dev/urandom` or `SecRandomCopyBytes` | macOS runner, both slices |
| iOS | `aarch64-apple-ios`, `aarch64-apple-ios-sim`, `x86_64-apple-ios` | XCFramework of `.a` | `SecRandomCopyBytes` | Simulator; device with signing |
| Android | `aarch64-linux-android`, `armv7-linux-androideabi`, `x86_64-linux-android` | `.so` per ABI in an AAR | `getrandom` or `SecureRandom` | x86_64 emulator; arm64 device |
| Bare metal | `thumbv7em-none-eabihf`, `riscv32imac-unknown-none-elf` | `rlib`/`staticlib` (Rust API, no FFI) | Board TRNG/QRNG callback | qemu; real board for RNG |
| WASM | `wasm32-unknown-unknown`, `wasm32-wasip1` | `.wasm` + JS glue | Host WebCrypto or WASI `random_get` | Node or wasmtime |

### Claim boundary

Nothing in this plan is validation evidence. A platform build that compiles is
a build, not an execution; an execution under qemu or an emulator is not a
device; a device test is not a laboratory entropy assessment; and no test in
this repository is an ACVP validation or a CMVP certificate. "FIPS ready" is
not claimed without the qualification that the module is *designed to be
submitted* for FIPS 140-3 validation.

## 2. What exists today

### Crates and their platform role

| Crate | Role today | Status |
| --- | --- | --- |
| `pqcore-ffi` | C ABI for the module boundary: opaque handles, `repr(C)` results, stable status codes; `crate-type = ["cdylib", "staticlib", "rlib"]` | Implemented; Linux host smoke test only |
| `pqcore-module` | The boundary: lifecycle, integrity, CASTs, DRBG, services | Implemented; no approved services |
| `pqcore-platform-std` | Host adapter: `/dev/urandom` on Unix, `BCryptGenRandom` on Windows, file-backed integrity region | Implemented; other targets return `Unsupported` |
| `pqcore-platform-wasm` | Host-supplied entropy and image for wasm | Provided; wasm32 build only |
| `pqcore-platform-baremetal` | Board-supplied entropy and mapped image | Provided; riscv32imac build only |
| `pqcore-entropy` | Health tests, SHAKE256 conditioning, QRNG transport, Android/iOS/Windows CSPRNG callbacks, mixed entropy | Mock-tested only; no physical source or device |
| `pqcore-hash`, `pqcore-drbg`, `pqcore-secret`, `pqcore-types` | Shared primitives used by all adapters | Implemented |

### C ABI surface

The header `include/pqcore.h` is generated by cbindgen (pinned 0.29.4 in CI)
from `pqcore-ffi` and checked by `scripts/check-headers.sh`.

| Type | Size | Layout |
| --- | ---: | --- |
| `pqcore_error_t` | 8 bytes | `int32_t code` at 0, `uint32_t detail` at 4 |
| `pqcore_service_output_t` | 8 bytes | `uint8_t indicator` at 0, `uint8_t reserved[3]`, `uint32_t written` at 4 |
| `pqcore_module_t` | 8 bytes | Opaque `uint64_t`; zero is never valid |

`PQCORE_ABI_VERSION` is 1 and `pqcore_abi_version()` returns it at run time.
The ABI deliberately uses only fixed-width integers: no `size_t`, `long`,
`bool`, `wchar_t`, or C enum values cross the boundary.

At plan time the crate exported 13 `pqcore_*` functions:

```text
pqcore_abi_version          pqcore_module_instantiate_drbg
pqcore_module_create        pqcore_module_integrity_check
pqcore_module_destroy       pqcore_module_last_error
pqcore_module_finalize      pqcore_module_random_bytes
pqcore_module_reseed        pqcore_module_self_test
pqcore_module_sha256        pqcore_module_state
pqcore_module_zeroize
```

### Threading, panic, and process model

- The FFI handle table is a process-global `std::sync::Mutex` over a
  `OnceLock`, with at most 16 live handles. Every FFI call is serialized, and
  an entropy callback invoked from inside a call **must not re-enter the FFI**
  or it deadlocks.
- The release profile sets `panic = "abort"`, so a panic cannot unwind across
  the C boundary in release builds. Debug/test builds unwind by default and
  must not be shipped as FFI artifacts.
- `pqcore-module` itself is clock-free and thread-free; the `std` dependency
  and the mutex live in `pqcore-ffi`.
- A search of `crates/module`, `crates/ffi`, and `crates/platform` at plan
  time found no process-spawning APIs (`fork`, `exec`, `posix_spawn`,
  `std::process`). Tests were not searched. iOS forbids spawning processes, so
  integration layers must keep it that way.

### Targets and tooling at plan time

`rust-toolchain.toml` pins Rust 1.100.0 and the `riscv32imac-unknown-none-elf`
target. CI adds `wasm32-unknown-unknown`, `thumbv7em-none-eabihf`,
`aarch64-unknown-linux-gnu`, and `s390x-unknown-linux-gnu`.

In the planning environment (x86_64 Linux, 4 cores) the installed targets are
`x86_64-unknown-linux-gnu`, `aarch64-unknown-linux-gnu`,
`s390x-unknown-linux-gnu`, `riscv32imac-unknown-none-elf`,
`thumbv7em-none-eabihf`, and `wasm32-unknown-unknown`. `rustup target list`
also offers musl, Windows, Apple, Android, and WASI targets for this toolchain,
but they are **not installed** here. `cbindgen`, `clang`, `lld`, `valgrind`,
`node`, and Miri (on `nightly-2026-08-21`) are available; qemu, musl-gcc,
Windows/Apple/Android cross linkers, `wasmtime`, and `wasm-bindgen` are not.

### Measured facts on the current Linux artifacts

From the local x86_64 debug build at plan time:

- `libpqcore_ffi.a`, `libpqcore_ffi.rlib`, and `libpqcore_ffi.so` exist.
- The `.so` is ELF64 `DYN`, x86-64, and has **no SONAME**.
- Its `NEEDED` entries are `libgcc_s.so.1`, `libc.so.6`, and
  `ld-linux-x86-64.so.2`; there is no RPATH/RUNPATH.
- Its dynamic export table contains exactly the 13 `pqcore_*` symbols, and
  nothing else.

These are starting points, not a finished packaging story: the missing SONAME
is the first thing Section 4 fixes.

## 3. Common packaging decisions

### Artifact naming and versioning

| Concept | Rule |
| --- | --- |
| Crate version | Semver of the Rust crate (`0.1.0` today); independent of ABI |
| ABI version | `PQCORE_ABI_VERSION`, currently 1; any layout, signature, constant, or semantic break bumps it |
| Linux SONAME | `libpqcore_ffi.so.1` (major = ABI); real file `libpqcore_ffi.so.1.0.0` |
| macOS install name | `@rpath/libpqcore_ffi.1.dylib`; `compatibility_version 1.0.0`, `current_version 1.0.0` |
| Windows DLL | `pqcore_ffi.dll` for ABI 1; on an ABI break ship `pqcore_ffi-2.dll`, never replace in place |
| Header | `pqcore.h`; it defines `PQCORE_ABI_VERSION` and consumers must compare it with `pqcore_abi_version()` |
| Symbol version | Optional ELF version script `PQCORE_1 { global: pqcore_*; local: *; };` |

Adding a function is ABI-compatible. Removing or changing one, changing a
`repr(C)` struct, changing an error code's meaning, or changing handle
semantics is an ABI break.

### Static versus shared

| Consumer | Default | Reason |
| --- | --- | --- |
| Embedded firmware | Rust `rlib` (no FFI) | No `std`, no dynamic loader |
| iOS app | Static `.a` in an XCFramework | App Store delivery, no embedded dylib complexity |
| Android app | Shared `.so` per ABI | Platform convention and APK/AAB packaging |
| Windows app | Static `.lib` preferred; DLL when several consumers need one copy | Avoids DLL search-path issues |
| Linux system package | Shared `.so` plus static `.a` | Distro policy and embedding both matter |
| macOS app | Static `.a` preferred; universal `.dylib` for Homebrew | Same tradeoff as Linux |
| WASM | One `.wasm` | No dynamic linking |

Static linking means the consumer pays the system link line (the existing C
smoke test uses `-lpthread -ldl -lm` on Linux) and gets one self-contained
image. Shared linking means a single installable copy, but also permits
`LD_PRELOAD`/DLL search-order interposition; that is a deployment tradeoff to
document, not a vulnerability claim.

### Symbol visibility and ABI checks

- Keep the current behavior: only `#[unsafe(no_mangle)] pub extern "C"`
  functions are exported from the cdylib.
- Add a version script on Linux and an exported-symbols list on macOS so a
  future accidental export fails review.
- On Windows, keep a checked-in `pqcore.def` as the reviewable canonical
  export list and compare it with `dumpbin /exports` output.
- Run a header-to-export cross-check: every function declared in
  `include/pqcore.h` exists in the binary, and nothing else does.
- Compile-time asserts in C (and C++17) for every type size and offset, for
  every compiler in the matrix.

### Threading, panic, and callback contract

- Ship FFI artifacts from a profile with `panic = "abort"`. If a debug artifact
  is ever shipped, it must use `panic = "abort"` too.
- Document that calls are serialized by one global mutex and that callbacks
  must not call back into PQCore.
- Callbacks (entropy, QRNG transport) run on the caller's thread while the
  lock is held; they must be short, non-blocking, and must not allocate on
  constrained targets.
- No global destructor, no `atexit` reliance, no process-wide signal handlers:
  handles are destroyed explicitly.

### Header ownership

`include/pqcore.h` is generated, checked in, and diffed by
`scripts/check-headers.sh`; `scripts/generate-headers.sh` regenerates it. The
cbindgen configuration (`cbindgen.toml`) is the source of truth for naming and
C/C++ compatibility. Platform packages install this exact header; no platform
gets a hand-edited variant.

### Installation layout

Unix-like prefix (FHS-style, `$prefix` usually `/usr/local` or `/usr`):

```text
$prefix/include/pqcore.h
$prefix/lib/libpqcore_ffi.a
$prefix/lib/libpqcore_ffi.so.1.0.0
$prefix/lib/libpqcore_ffi.so.1 -> libpqcore_ffi.so.1.0.0
$prefix/lib/libpqcore_ffi.so   -> libpqcore_ffi.so.1
$prefix/lib/pkgconfig/pqcore.pc
$prefix/lib/cmake/pqcore/pqcoreConfig.cmake
$prefix/share/doc/pqcore/LICENSE
$prefix/share/doc/pqcore/README.md
$prefix/share/doc/pqcore/sbom/pqcore.spdx
```

Windows prefix (vcpkg or a developer SDK):

```text
%PREFIX%\include\pqcore.h
%PREFIX%\lib\pqcore_ffi.lib          # static lib or import lib
%PREFIX%\bin\pqcore_ffi.dll
%PREFIX%\lib\pkgconfig\pqcore.pc
%PREFIX%\share\pqcore\cmake\pqcoreConfig.cmake
%PREFIX%\share\pqcore\LICENSE
```

### pkg-config and CMake

Planned `pqcore.pc` (values substituted at install time):

```pc
prefix=/usr/local
exec_prefix=${prefix}
libdir=${exec_prefix}/lib
includedir=${prefix}/include

Name: pqcore
Description: PQCore post-quantum cryptographic module C ABI
Version: 0.1.0
Libs: -L${libdir} -lpqcore_ffi
Libs.private: -lpthread -ldl -lm
Cflags: -I${includedir}
```

`Libs.private` must be derived from the actual link line of each target, not
copied blindly; the list above is what the existing Linux C smoke test links.
The CMake package exports one imported target, `pqcore::pqcore_ffi`, with
`IMPORTED_LOCATION`, `INTERFACE_INCLUDE_DIRECTORIES`, and the same transitive
system libraries.

## 4. Linux

### Targets

| Triple | std offered by rustup at plan time | Planned artifact | Execution path |
| --- | --- | --- | --- |
| `x86_64-unknown-linux-gnu` | yes (installed) | `.a`, `.so` | Native |
| `aarch64-unknown-linux-gnu` | yes (installed) | `.a`, `.so` | qemu-aarch64 or arm64 runner |
| `riscv64gc-unknown-linux-gnu` | yes | `.a`, `.so` | qemu-riscv64 |
| `s390x-unknown-linux-gnu` | yes (installed) | `.a`, `.so` | qemu-s390x (big-endian; executed in CI) |
| `x86_64-unknown-linux-musl` | yes | static `.a` | Native musl or container |
| `aarch64-unknown-linux-musl` | yes | static `.a` | qemu-aarch64 |
| `riscv64gc-unknown-linux-musl` | yes | static `.a` | qemu-riscv64 |

No `s390x-unknown-linux-musl` target was offered at plan time, so s390x is
glibc only.

### glibc and musl

- **glibc:** the default `.so` and `.a`. Record the minimum glibc of the build
  toolchain at build time (do not guess it) and test in a container matching
  the oldest supported distribution.
- **musl:** prefer a fully static artifact (`.a` linked with `+crt-static`, or
  a static executable). A musl `.so` is possible but unusual; if built, it is
  a separate artifact with its own SONAME and tests.
- Never mix musl and glibc objects in one process. The artifacts are not
  interchangeable, and their names must say which libc they target.

### Static `.a` versus shared `.so`

- `.a` is the reference artifact for embedding and for the reproducible-build
  check (`scripts/check-reproducible.sh` already hashes
  `release/libpqcore_ffi.a` from two clean builds).
- `.so` is for system installation. It must get:
  - `-Wl,-soname,libpqcore_ffi.so.1`;
  - `-Wl,--version-script=pqcore.map` (or equivalent visibility control);
  - `-Wl,-z,relro,-z,now,-z,noexecstack`;
  - `-Wl,--no-undefined` / `-Wl,-z,defs`;
  - no RPATH/RUNPATH (the consumer chooses).
- Static consumers link the system libraries themselves; shared consumers get
  them through `Libs.private`/CMake.

### Endianness and word size

s390x is big-endian and riscv64 is 64-bit little-endian. Encodings are
explicit (`PQC-PORT-003`), and execution proves the code paths. A big-endian
KAT under qemu-s390x is the strongest endianness evidence; `pqcore-hash` tests
now execute there in CI (the portability job installs the s390x cross sysroot).

### Entropy

`pqcore-platform-std::OsEntropy` reads `/dev/urandom` on Unix. That works in
normal containers but may be unavailable in early boot or a stripped chroot.
A `getrandom(2)` callback is the planned alternative, not implemented in the
crate today. Raw TRNG/QRNG sources must go through `pqcore-entropy` health
tests and conditioning; `/dev/urandom` is the OS CSPRNG and does not need
PQCore's conditioning.

### Testing

- x86_64 Linux: static and shared C smoke (`scripts/check-ffi-smoke.sh`
  already links and runs the static library).
- aarch64/riscv64/s390x: cross-build here; qemu execution in CI when qemu and
  the cross toolchain are installed. This host has only aarch64 (qemu-aarch64
  plus aarch64-linux-gnu-gcc), so aarch64 executes under qemu here and in CI;
  CI also installs the s390x cross sysroot and executes `pqcore-hash` there.
  riscv64 has no cross toolchain and remains unchecked. A build is not a run.
- musl: build and run in a musl container once the target and linker exist.
- Header contract: `scripts/check-headers.sh` (cbindgen diff, C11 smoke,
  C++17 include).

### Honest limits

qemu-user binaries for aarch64, riscv64 and s390x are installed, and the
aarch64 cross toolchain is present. No musl toolchain, no riscv64/s390x cross
toolchain or sysroot, and no non-x86 hardware is present, so on this host only
x86_64 (glibc) and aarch64-under-qemu are executed. CI additionally executes
s390x under qemu (it installs the s390x cross sysroot); riscv64 is not checked
by the current scripts.

## 5. Windows

### Targets

| Triple | std offered by rustup at plan time | Planned artifact | Execution path |
| --- | --- | --- | --- |
| `x86_64-pc-windows-msvc` | yes | `.lib` static, `.dll` + import lib | Windows runner |
| `aarch64-pc-windows-msvc` | yes | `.lib`, `.dll` | ARM64 Windows runner/device |
| `x86_64-pc-windows-gnu` | yes | `.a` static, `.dll` + `.dll.a` | Windows runner with MinGW |

`x86_64-pc-windows-gnullvm` exists as a target but is not planned now.

### Static versus DLL

- Static is the default recommendation for an application: it avoids DLL
  search-path hijacking and version skew.
- A DLL is justified when several processes need one copy or when the library
  is serviced independently. Install it beside the application, not in
  `System32`; load it with a full path or `SetDefaultDllDirectories`.
- MSVC runtime choice matters: the default dynamic CRT (`/MD`) requires the
  VC++ redistributable; `+crt-static` (`/MT`) removes that dependency but
  duplicates CRT state. The ABI transfers no allocation ownership across the
  boundary (all buffers are caller-provided), but objects such as the handle
  mutex live inside the library, so never mix CRTs within one module.
- MinGW consumers must avoid mixing msvcrt and UCRT in one process; document
  the supported combination after it is tested.

### Symbol exports

`#[unsafe(no_mangle)] pub extern "C"` produces undecorated names on x86_64 and
ARM64. Verify with `dumpbin /exports pqcore_ffi.dll` (MSVC) or `objdump -p`
(MinGW). Do not use `--export-all-symbols`. Keep `pqcore.def` as the canonical
list and fail the build if the DLL exports anything else.

The header can optionally declare `__declspec(dllimport)` behind a
`PQCORE_DLL` macro for DLL consumers; static consumers define nothing. This
does not change the ABI.

### ABI and struct layout

- Windows is LLP64; the ABI uses only `int32_t`, `uint32_t`, `uint8_t`, and
  `uint64_t`, so `long` width cannot leak in.
- `pqcore_error_t` and `pqcore_service_output_t` are 8 bytes with alignment
  4; `pqcore_module_t` is 8 bytes with alignment 8. Both MSVC x64/ARM64 and
  MinGW x86_64 agree.
- Calling convention is the platform C convention (Microsoft x64 / AAPCS64);
  never add `__stdcall`.
- The C test compiles under MSVC (C11 `static_assert` or the `_Static_assert`
  fallback) and MinGW with `offsetof` asserts.

### Entropy

`pqcore-platform-std` provides OS entropy on Unix (`/dev/urandom`) and on
Windows (`BCryptGenRandom` through `pqcore_entropy::WindowsCsprng`); other
targets return `Unsupported`. The Windows CNG call is the crate's only
inventoried `unsafe` boundary, in a platform adapter outside the PQCore
cryptographic boundary:

```c
/* Host integration layer, outside the forbid(unsafe_code) boundary. */
NTSTATUS status = BCryptGenRandom(NULL, buffer, (ULONG)length,
                                  BCRYPT_USE_SYSTEM_PREFERRED_RNG);
```

- Link `bcrypt.lib`.
- Never fall back to `rand()`, time, or a deprecated `CryptGenRandom`.
- Map failure to a typed PQCore error; the adapter zeroizes failed output.
- The DRBG instantiation path needs at least 48 bytes: 32 entropy bytes plus
  a 16-byte nonce.

### vcpkg-style packaging

A planned port (`ports/pqcore/`) contains:

- `vcpkg.json`: name `pqcore`, version `0.1.0`, no dependencies.
- `portfile.cmake`: `vcpkg_execute_required_process` running cargo for the
  triplet's Rust target, then install header, static/import lib, DLL, `.pc`,
  CMake config, LICENSE.
- Triplet mapping: `x64-windows`/`x64-windows-static` to
  `x86_64-pc-windows-msvc`; `arm64-windows` to `aarch64-pc-windows-msvc`;
  `x64-mingw-dynamic`/`x64-mingw-static` to `x86_64-pc-windows-gnu`.
- Features: `shared` (DLL) and `static` (default on Windows), plus a
  `crt-static` feature if both CRT modes are supported.
- A consumer test that compiles `tests/ffi_header_smoke.c` against the
  installed package and runs it.

vcpkg is a packaging plan only; no port exists. Conan is an open alternative
if vcpkg's triplet model does not fit.

### Testing

Build and run on a Windows runner: unit tests, C11/C++17 header compile,
static and DLL smoke, `dumpbin` export diff, and the entropy callback test.
ARM64 Windows needs an ARM64 runner or device. Wine can execute simple PE
binaries but is not a substitute for the MSVC runtime and is not present here.

### Honest limits

No Windows host exists in this environment, so no Windows artifact has been
built. Artifact file names above are the conventional Cargo outputs and must
be confirmed on a runner.

## 6. macOS

### Targets and universal binaries

| Triple | std offered at plan time | Slice |
| --- | --- | --- |
| `aarch64-apple-darwin` | yes | arm64 |
| `x86_64-apple-darwin` | yes | x86_64 |

Build both, then combine:

```sh
lipo -create -output libpqcore_ffi.a \
  target/aarch64-apple-darwin/release/libpqcore_ffi.a \
  target/x86_64-apple-darwin/release/libpqcore_ffi.a
lipo -archs libpqcore_ffi.a
```

For a dylib, lipo the two dylibs, then re-sign: lipo invalidates a code
signature. Use `-Wl,-headerpad_max_install_names` so `install_name_tool` can
change paths later.

### dylib versus static

- Static `.a` is preferred for application embedding; the universal archive
  is just two archives combined.
- A universal `.dylib` is for Homebrew/system installation:
  `-Wl,-install_name,@rpath/libpqcore_ffi.1.dylib`,
  `-Wl,-compatibility_version,1.0.0`, `-Wl,-current_version,1.0.0`, and an
  exported-symbols list. Verify with `otool -D`, `otool -L`, and `nm -g`.

### Entropy

`pqcore-platform-std` reads `/dev/urandom` on macOS. `getentropy(2)` is an
alternative, and `SecRandomCopyBytes` (already wrapped by `IosCsprng`) works on
macOS too. None of these alternatives is wired into the crate today.

### Codesigning and notarization

1. Ad-hoc signing for local tests: `codesign --force --sign -`.
2. Distribution: `codesign --force --options runtime --timestamp \
   --sign "Developer ID Application: ..." libpqcore_ffi.1.dylib`.
3. Notarize the distribution archive:
   `xcrun notarytool submit pqcore-macos.zip --keychain-profile ... --wait`.
4. Staple with `xcrun stapler staple` when the artifact is a suitable
   container.

Notarization requires an Apple Developer Program membership (paid) and
credentials that must live outside the repository. A bare dylib is usually
notarized as part of the archive/app that ships it; the exact packaging
matters and is an open question.

### Packaging

Homebrew formula (source build, universal bottle), pkg-config file, and CMake
config as in Section 3. Install prefix `/usr/local` on Intel and
`/opt/homebrew` on Apple silicon, or a brew-managed cellar path.

### Testing

A macOS runner is required (Rust cannot cross-compile to Darwin from Linux
without the Apple SDK). Run both universal slices on Apple silicon (x86_64
through Rosetta 2) and, if available, on an Intel Mac. Run the C smoke test,
the KAT harness, and a codesign verification (`codesign --verify --deep
--strict`).

### Honest limits

No macOS host or Apple SDK is present here; the Darwin targets are listed but
not installed. Universal-binary and notarization steps are unexecuted plans.

## 7. iOS

### Targets and artifact

| Triple | Use |
| --- | --- |
| `aarch64-apple-ios` | Physical device |
| `aarch64-apple-ios-sim` | Apple silicon simulator |
| `x86_64-apple-ios` | Intel simulator |

iOS gets a **static library**. A cdylib/embedded framework is possible but
adds dyld and signing complexity for no benefit. Combine simulator slices
with `lipo`, then:

```sh
xcodebuild -create-xcframework \
  -library ios-arm64/libpqcore_ffi.a -headers include \
  -library ios-sim/libpqcore_ffi.a -headers include \
  -output PQCore.xcframework
```

The XCFramework contains `pqcore.h`, a module map, and one static archive per
platform slice.

### Swift/ObjC bridging

Planned module map:

```text
module PQCore {
    header "pqcore.h"
    export *
}
```

A Swift wrapper owns one handle:

```swift
public final class PqcoreModule {
    private var handle: pqcore_module_t = 0
    public init() throws { /* pqcore_module_create, map error */ }
    deinit { _ = pqcore_module_destroy(handle) }
}
```

Rules:

- Map `pqcore_error_t` to a Swift `Error`; never drop the code.
- Pass buffers with `Data.withUnsafeBytes`/`withUnsafeMutableBytes` and never
  let the pointer escape the closure.
- Entropy callbacks must be C function pointers (`@convention(c)`) with a
  retained context object; no capturing Swift closure is passed directly.
- Handles are serialized by the global mutex, but the wrapper should still be
  single-owner; a call after `destroy` returns `PQCORE_INVALID_ARGUMENT`.

### No process spawning

The PQCore crates contain no process-spawning APIs, and iOS forbids
`fork`/`exec`/`posix_spawn`. The integration layer must not use
`Process`/`posix_spawn`, must not JIT, and must not load unsigned code. This is
a deployment constraint, not something the library enforces.

### Entropy and Keychain

- Entropy: `SecRandomCopyBytes(kSecRandomDefault, count, pointer)` from
  `Security.framework`; return an error unless it returns `errSecSuccess`.
  The `IosCsprng` adapter already zeroizes failed output.
- Keychain is **not** an entropy source. It is the place to store long-term
  keys or wrapped DRBG state (`kSecClassGenericPassword`), with
  `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly` or stricter. The
  `pqcore-types::StateStore` trait exists, but no iOS implementation is
  committed.

### App Store constraints

- All executable code is signed as part of the app; a static library is
  covered by the app signature.
- Bitcode is removed from modern Xcode; do not add it.
- If the app uses required-reason APIs (the planned library does not), add a
  privacy manifest. Audit at integration time.
- Cryptography triggers Apple's export-compliance question. Provide
  `ITSAppUsesNonExemptEncryption` accurately and get any export determination
  from the appropriate counsel; this document is not legal advice.
- Deployment target (`IPHONEOS_DEPLOYMENT_TARGET`) must be at least Rust's
  minimum supported iOS version.

### Testing

Simulator tests run on a macOS runner for both simulator architectures. A
physical device requires signing and a developer account. Device testing is
the only way to exercise the real `SecRandomCopyBytes`, entitlements, and
Keychain access-group behavior.

### Honest limits

No iOS build, simulator, or device exists in this environment. App Store
acceptance is not planned as a claim anywhere.

## 8. Android

### Targets and ABI splits

| Triple | ABI directory | Notes |
| --- | --- | --- |
| `aarch64-linux-android` | `arm64-v8a` | Primary phone ABI |
| `armv7-linux-androideabi` | `armeabi-v7a` | 32-bit; AAPCS aligns `uint64_t` to 8 |
| `x86_64-linux-android` | `x86_64` | Emulator |

`i686-linux-android` is not planned: 32-bit x86 brings the alignment
divergence discussed in Section 1.

### NDK build

- Use NDK r28 or newer, where 16 KB page size is the default. On older NDKs
  add `-Wl,-z,max-page-size=16384`.
- Set `CC_<target>`, `AR_<target>`, `CARGO_TARGET_<TRIPLE>_LINKER` from the
  NDK toolchain, or use `cargo ndk`:

  ```sh
  cargo ndk -t arm64-v8a -t armeabi-v7a -t x86_64 \
    -o android/src/main/jniLibs build --release
  ```

- Keep `-Wl,-z,relro,-z,now,-z,noexecstack`; keep the build ID.
- Strip debug info in release, but keep the dynamic symbol table:
  `llvm-strip --strip-debug`.
- `minSdkVersion`: `getrandom(2)` requires API 28; below that use
  `/dev/urandom`. Document the chosen minimum.

### JNI wrapper

Two acceptable designs:

1. A small C JNI shim exporting `Java_...` functions, built with the NDK, that
   calls the `pqcore_*` C ABI.
2. A Rust wrapper crate using the `jni` crate (third-party, outside the
   boundary) that depends on `pqcore-ffi`.

Recommended shape: Kotlin/Java facade plus a thin native shim. The facade:

```kotlin
object Pqcore {
    init { System.loadLibrary("pqcore_ffi") }
    external fun create(): Long
    external fun destroy(handle: Long)
    external fun sha256(handle: Long, input: ByteArray): ByteArray
}
```

Rules:

- The wrapper lives outside the cryptographic boundary and outside the
  no-dependency workspace crates.
- Keep R8 rules: `-keepclasseswithmembernames class * { native <methods>; }`.
- Do not expose raw pointers or handles to untrusted app code beyond the
  facade.
- The native shim must not cache the JNIEnv across threads; `getrandom` needs
  no JVM at all, which is why it is preferred.

### Entropy

- Preferred: `getrandom(2)` on API 28+, `/dev/urandom` below, through
  `AndroidCsprng` or `OsEntropy`.
- Alternative: `java.security.SecureRandom.nextBytes` through JNI. It adds a
  JVM dependency but works on old API levels.
- Android Keystore is for protecting keys/state, not for entropy. Keys may be
  non-exportable and TEE/StrongBox-backed; the module itself is software-only.
  A `StateStore` implementation would live in the app and wrap DRBG state with
  a Keystore key if that policy is chosen.
- Never seed from time, device IDs, or `Math.random`.

### Packaging

- AAR containing `jni/<abi>/libpqcore_ffi.so` (or a Prefab package), the
  Kotlin facade, and `AndroidManifest.xml`.
- Publish all three ABIs; Play's App Bundle delivers the right one per device.
- Set `android:extractNativeLibs="false"` and let AGP align uncompressed
  libraries, or keep extraction enabled deliberately.
- Verify 16 KB compatibility with `zipalign -c -P 16 -v 4 app.apk` and
  `llvm-readelf -l` (LOAD alignment at least 0x4000).
- Upload native debug symbols separately if crash symbolication is wanted; do
  not ship unstripped binaries.

### Testing

- x86_64 emulator on Linux/KVM for the JNI facade and C ABI.
- `arm64-v8a` needs a real device or very slow full emulation.
- `armeabi-v7a` needs a 32-bit capable device/emulator.
- Instrumented tests (`connectedAndroidTest`) exercise the facade; host-side
  Rust tests already cover the algorithm below it.

### Honest limits

The Android SDK, NDK 30.0.16248370, emulator 37.3.10 and an x86_64 API 37 AVD
are installed, and `/dev/kvm` is present, but the emulator refuses to start on
this host: it requires at least 4 GiB of RAM and the machine reports 3.8 GiB
total (`free -m`: 3808 MiB). No device is attached. ABI-specific behavior,
instrumented tests and Keystore-backed storage therefore remain device-only
evidence; the Android artifacts are build evidence only.

## 9. Embedded and bare metal

### Targets

| Triple | Core | std | Evidence today |
| --- | --- | --- | --- |
| `thumbv7em-none-eabihf` | Cortex-M4F/M7F | none | Builds in this environment/CI |
| `riscv32imac-unknown-none-elf` | RV32IMAC | none | Builds in this environment/CI; pinned in `rust-toolchain.toml` |

### The C ABI crate is not the embedded artifact

`pqcore-ffi` depends on `std` (the handle table uses `Mutex` and `OnceLock`)
and does **not** build for `thumbv7em-none-eabihf`; at plan time the attempt
failed with a missing `#[panic_handler]` and 96 compiler errors, including
unresolved `std` items. Embedded integration therefore uses the Rust API of
`pqcore-module` plus
`pqcore-platform-baremetal`, not the C ABI. A separate `no_std` C ABI would be
a new design, and is not planned here.

### Firmware shape

A minimal firmware crate:

```rust
#![no_std]
#![no_main]

use pqcore_module::Module;
use pqcore_platform_baremetal::BoardEntropy;

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}
```

- The final binary owns the panic handler; PQCore crates do not define one.
- Entry and vector table come from `cortex-m-rt`, `riscv-rt`, or custom
  startup code (third-party, outside this workspace).
- No heap: all buffers are caller-provided workspace buffers
  (`PQC-PORT-004`).
- `pqcore-module` is clock-free and thread-free; the caller serializes access.
  No critical-section dependency exists.

### Linker scripts

A board-specific `memory.x` (values are placeholders, not a board claim):

```ld
MEMORY {
  FLASH : ORIGIN = 0x08000000, LENGTH = 512K
  RAM   : ORIGIN = 0x20000000, LENGTH = 128K
}
```

The script must place `.text`/`.rodata` in flash, `.data`/`.bss`/`.uninit` in
RAM, reserve the stack at the top of RAM, and fail the link if the regions
overflow. Do not publish a linker script as authoritative for a board without
testing it.

### Entropy

- `BoardEntropy<F>` wraps a board callback. A TRNG register read, a QRNG
  transport, or a vendor RNG driver lives in the board crate.
- Wrap hardware sources in `CheckedEntropy` with health-test cutoffs derived
  from an assessed min-entropy. The crate's default `full_entropy_8bit()`
  parameters are shapes, not an assessment.
- `Module::instantiate_drbg` needs 32 entropy bytes plus a 16-byte nonce.
- If a board has no RNG, provisioning a seed is a policy decision with its own
  threat model; it is not an entropy source. Do not use uninitialized RAM,
  cycle counters, or ADC noise without analysis.
- `IdQuantiqueQrng` is available when a QRNG transport is implemented.

### Size and stack budgets

Current `scripts/check-size.sh` text-section budgets on
`riscv32imac-unknown-none-elf` (defaults, one crate object each):

| Crate | Budget (bytes) |
| --- | ---: |
| `pqcore-hash` | 32 768 |
| `pqcore-math` | 8 192 |
| `pqcore-module` | 40 960 |
| `pqcore-drbg` | 4 096 |
| `pqcore-mlkem` | 20 480 |
| `pqcore-entropy` | 4 096 |
| `pqcore-mlkem-simd` | 8 192 |

These are per-crate text budgets, not a final firmware image. `check-stack.sh`
measures ML-KEM on the host against a 64 KiB stack budget. Embedded worst-case
stack must be measured per target with `-Z emit-stack-sizes` plus
`cargo-call-stack`, or by painting the stack on a board; no number is claimed
until then. A baseline Cortex-M4F has only a single-precision FPU, so `f64`
code may be soft-float on a given board (Cortex-M7F variants can differ); the
boundary is integer-only, but the experimental FN-DSA crate is not, which is
another reason it is outside the boundary.

### Testing

- Build both targets (verifiable here).
- qemu-system-arm / qemu-system-riscv32 with semihosting for a smoke test
  (qemu is not installed here).
- Real board for TRNG/QRNG, flash, MPU, and power behavior.
- `size` on the final ELF; stack analysis as above.
- Miri is host-only and cannot run these cross targets; the pure Rust crates
  can still be Miri-checked on the host in the existing subset.

### Honest limits

No board, debugger, or qemu is present here. Build success is the only
embedded evidence today, plus host-side unit tests.

## 10. WebAssembly

### Targets

| Triple | Environment | Status at plan time |
| --- | --- | --- |
| `wasm32-unknown-unknown` | Browser, Node, edge | std offered; build verified here for the `no_std` crates |
| `wasm32-wasip1` | WASI preview 1 (server/CLI) | std offered; not installed here |
| `wasm32-wasip2` | Component model | std offered; not planned now |

`wasm32-unknown-unknown` has no OS and no entropy of its own:
`pqcore-platform-wasm` requires the host to supply a CSPRNG through
`HostEntropy` and the module image through `HostIntegrityRegion`.

### Artifacts and wasm-bindgen

- The `no_std` crates build as ordinary wasm libraries.
- `pqcore-ffi` type-checks for `wasm32-unknown-unknown` (verified at plan
  time), but calling its C ABI from JavaScript means manual pointer and memory
  management.
- Plan a separate `pqcore-wasm` wrapper crate (outside the boundary) that
  exposes a small JS API with `wasm-bindgen`. wasm-bindgen is a third-party
  build tool; pin it and treat generated glue as build output that is never
  hand-edited.
- For WASI, build a cdylib or binary and run it under wasmtime/wasmer; WASI
  provides `random_get`.

### Entropy

- Browser: `crypto.getRandomValues(new Uint8Array(n))`; browsers require a
  secure context (HTTPS or localhost).
- Node: `globalThis.crypto.getRandomValues` on modern versions, or
  `require("crypto").randomFillSync`.
- WASI: `random_get` from the WASI runtime.
- Wire all of these through `HostEntropy`. Never fall back to `Math.random`.
- The host is trusted for entropy; the crate explicitly makes no claim that
  the host is trustworthy. A compromised browser or runtime owns the entropy.

### Browser versus Node

| Concern | Browser | Node / WASI |
| --- | --- | --- |
| Filesystem | None; embed the integrity image | Available |
| Threads | Only with shared memory and COOP/COEP; keep single-threaded | Keep single-threaded unless tested |
| Binding target | `--target web` or bundler | `--target nodejs` or WASI |
| Entropy | WebCrypto | Node WebCrypto or WASI `random_get` |
| Delivery | npm package with `.wasm`, JS, `.d.ts` | npm package or raw `.wasm` |

### Packaging

- npm package (for example `@pqcore/wasm`) containing the `.wasm`, JS glue,
  TypeScript declarations, LICENSE, and SBOM.
- Separate builds for web and Node; do not ship one glue file for both.
- Keep exported names stable; do not run an optimizer that renames exports
  without a checked export list.

### Testing

- Build for `wasm32-unknown-unknown` (verifiable here).
- Execute under Node with hand-written glue, or under wasmtime for WASI, once
  a harness exists. Node is present here, but `wasm-bindgen` and `wasmtime`
  are not.
- Browser tests need Playwright and a browser on a hosted runner.
- Miri does not support wasm targets.

### Honest limits

No wasm execution test exists today, only builds. Browser and Node entropy
behavior is host evidence, not PQCore evidence.

## 11. Cross-cutting release engineering

### Cross toolchains

| Need | Preferred | Alternatives |
| --- | --- | --- |
| Linux aarch64/riscv64/s390x | Native runner or qemu | `cross`, `cargo-zigbuild` |
| Windows MSVC | Windows runner | `cargo-xwin` (not equivalent to native) |
| Windows MinGW | `x86_64-w64-mingw32` toolchain | Windows runner |
| macOS/iOS | macOS runner with Xcode | None from Linux |
| Android | NDK on Linux | `cargo-ndk` |
| Embedded | rustup target + board linker | qemu for smoke tests |

Record toolchain and linker versions per artifact. A cross-built artifact is
labeled as such; it never claims native execution.

### CI build/test matrix

The current workflow runs only on `ubuntu-latest`. Planned additions:

| Job | Runner | Targets | Executes | Cost class |
| --- | --- | --- | --- | --- |
| Linux native (exists) | ubuntu | x86_64 glibc | Tests, FFI smoke, size, stack, reproducibility | Hosted |
| Linux cross | ubuntu | aarch64, riscv64, s390x, musl | Build; qemu where installed | Hosted |
| Windows | windows | x86_64 MSVC + MinGW | Tests, FFI smoke, exports, entropy callback | Hosted |
| Windows ARM64 | windows arm64 | aarch64 MSVC | Build; run on device | Hosted + device |
| macOS | macOS | both Darwin slices, universal | Tests, FFI smoke, codesign verify | Hosted |
| iOS | macOS | device + simulators | XCFramework; simulator tests | Hosted + Apple program |
| Android | ubuntu | 3 ABIs | AAR build; x86_64 emulator tests | Hosted + device |
| WASM | ubuntu | wasm32, wasip1 | Build; Node/wasmtime smoke | Hosted |
| Embedded | ubuntu | thumbv7em, riscv32imac | Build; qemu smoke | Hosted |
| Hardware lab | external | boards, phones, HSM/TPM | Entropy, page size, secure storage | Paid/device |

Runner labels change over time; treat the names as plan placeholders and
verify them when the jobs are added.

### Reproducible builds

`scripts/check-reproducible.sh` already builds `libpqcore_ffi.a` twice on
Linux x86_64 and compares SHA-256. Extend the same idea per target:

- `--remap-path-prefix` for absolute paths; `CARGO_INCREMENTAL=0`.
- ELF: already deterministic in the existing check.
- PE: pass `/Brepro` (MSVC) and avoid embedded timestamps/PDB paths.
- Mach-O: `ZERO_AR_DATE=1` for archives; `-no_uuid` where supported.
- Signed artifacts are not bit-reproducible (timestamps and signature blobs);
  reproduce the unsigned artifact and record the signature separately.

Do not claim reproducibility for a target before the two-build hash check
passes there.

### SBOM and provenance

`sbom/pqcore.spdx` (SPDX 2.3) exists and `cargo xtask sbom --check` verifies
freshness. Each release artifact should ship:

- its SPDX SBOM (including Rust std/system libraries it links);
- `SHA256SUMS`;
- a provenance record: git commit, Rust version, target triple, linker and
  C library, flags, and which CI job produced it.

This is a record, not a SLSA certification or an attestation claim.

### Signing

| Artifact | Planned signing | Status |
| --- | --- | --- |
| Checksums/release index | minisign or GPG; Sigstore optional | Not implemented |
| macOS dylib/app | Developer ID Application + notarization | Requires paid Apple program |
| Windows DLL/EXE | Authenticode (OV/EV certificate) | Requires a purchased certificate |
| Android APK/AAB | App signing key (Play App Signing optional) | Consumer responsibility |
| Android AAR on Maven | PGP signature | Not implemented |
| npm package | npm provenance/Sigstore | Not implemented |
| Firmware | Vendor secure-boot key | Board/vendor responsibility |

No signature exists today. Signing keys are never stored in the repository.

### Versioning and release artifacts

- Workspace version `0.1.0`; ABI version 1; SONAME/install name derived from
  the ABI major.
- Keep artifact and symbol names stable. Deprecate a C function for at least
  one ABI major before removal, with a header note.
- Planned artifact set:

  | Artifact | Contents |
  | --- | --- |
  | `pqcore-<v>-<target>-<libc>.tar.gz` | Static and shared libs, `pqcore.h`, `.pc`, CMake config, LICENSE, SBOM, SHA256SUMS |
  | `pqcore-<v>-android.aar` | Kotlin facade, `jni/<abi>/*.so`, prefab metadata |
  | `pqcore-<v>.xcframework.zip` | iOS device/simulator slices, header, module map |
  | `pqcore-<v>-wasm.tgz` | Web and Node wasm builds, JS, `.d.ts` |
  | `pqcore-<v>-vcpkg-port.tar.gz` | vcpkg port files |
  | `pqcore-<v>-sbom.spdx` | Aggregate SPDX document |

  One tarball per target/libc combination; never label a musl archive as
  glibc or a cross build as native.

## 12. Test and evidence plan

| Platform | Build | Execute | FFI smoke | KAT | `no_std` build | Miri subset | Honest limit |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Linux x86_64 glibc | Yes, here | Yes | Yes (static; shared planned) | Yes | n/a (std) | Yes | Only platform executed today |
| Linux x86_64 musl | Target not installed | Container | Planned | Planned | n/a | Yes (host code) | Not verified |
| Linux aarch64 | Cross-check | qemu-aarch64 (CI job) | Planned | Under qemu | n/a | No | Executed under qemu in CI; no arm64 hardware |
| Linux riscv64 | Not in scripts | qemu | Planned | Under qemu | n/a | No | No riscv64 cross toolchain today |
| Linux s390x | Cross-check | qemu-s390x (CI job) | Planned | Under qemu (big-endian) | n/a | No | Executes in CI; this host lacks the s390x cross toolchain |
| Windows MSVC | Runner | Runner | Planned | Planned | n/a | No | No Windows host here |
| Windows MinGW | Runner | Runner | Planned | Planned | n/a | No | No Windows host here |
| macOS universal | macOS runner | Both slices | Planned | Planned | n/a | No | No Apple SDK here |
| iOS | macOS runner | Simulator; device needs signing | Simulator | Planned | n/a | No | Device needs paid account |
| Android | NDK | x86_64 emulator; arm64 device | Planned | Planned | n/a | No | SDK/NDK/emulator/AVD exist, but the emulator needs ≥4 GiB RAM and this host has 3.8 GiB, so no Android execution here |
| thumbv7em | Yes, here | qemu/board | Not applicable (no C ABI) | `no_std` harness only | Yes | No | No board here |
| riscv32imac | Yes, here | qemu/board | Not applicable (no C ABI) | `no_std` harness only | Yes | No | No board here |
| wasm32 | Yes, here | No (Node glue absent) | JS not C | Planned | Yes | No | No wasm execution today |
| wasm32-wasip1 | Target not installed | No (wasmtime absent) | JS not C | Planned | Yes | No | No runtime here |

Test layers, defined once:

- **Unit/property:** `cargo test --workspace` on the host; the platform-neutral
  core is the same code everywhere.
- **FFI smoke:** C11 compile, link, and run against the static library;
  C++17 header include; static asserts for sizes and offsets. The existing
  `scripts/check-ffi-smoke.sh` is the x86_64 Linux instance.
- **KAT:** the full official corpus on the host, and on a foreign platform
  only when the harness actually executes there. A cross-build is never KAT
  evidence.
- **`no_std`:** build every crate in `scripts/no-std-crates.txt` for
  riscv32imac, thumbv7em, and wasm32.
- **Miri subset:** the steps selected in `scripts/check-miri.sh`; host only,
  strict provenance. Every selected test function runs (no `--skip`), with
  loop counts scaled under `cfg(miri)` where a full workload exceeds the
  interpreter budget, and CI runs one job per step (`PQCORE_MIRI_STEP`). The C
  ABI is excluded because it crosses a foreign boundary. Pure callback
  adapters (wasm/baremetal/entropy) are fair game.
- **Valgrind/ctgrind:** Linux x86_64 only; not a cross-platform constant-time
  claim.
- **Honest limit:** emulators and qemu do not model a device's entropy,
  secure storage, page size, or power; none of these results is a platform
  certification.

## 13. What is verifiable here versus what needs devices or paid infrastructure

At plan time, in this environment (x86_64 Linux, Rust 1.100.0, 4 cores).
The tables record what can run here, not results: no row is a pass unless the
document reports one.

### Verifiable here

| Item | How |
| --- | --- |
| Workspace format, lint, tests, docs | `cargo fmt`, `cargo clippy`, `cargo test`, `cargo doc` |
| FFI static C smoke on x86_64 Linux | `scripts/check-ffi-smoke.sh` |
| Header contract | `scripts/check-headers.sh` (cbindgen diff, C11/C++17) |
| `no_std` builds for riscv32imac and thumbv7em | `scripts/check-no-std.sh`, `scripts/check-portability.sh` |
| wasm32-unknown-unknown builds | `scripts/check-portability.sh`; `cargo check -p pqcore-ffi --target wasm32-unknown-unknown` was verified |
| aarch64 and s390x compile checks | `scripts/check-portability.sh` |
| riscv32imac size budgets | `scripts/check-size.sh` |
| Host ML-KEM stack measurement | `scripts/check-stack.sh` |
| Reproducible x86_64 Linux static library | `scripts/check-reproducible.sh` |
| SBOM freshness | `cargo xtask sbom --check` |
| Miri subset | `scripts/check-miri.sh` on `nightly-2026-08-21` (installed) |
| ctgrind and Callgrind counts | `scripts/check-ctgrind.sh`, `scripts/check-ct-counts.sh` (Valgrind present) |

### Requires a device, emulator, toolchain, or paid infrastructure

| Item | Why |
| --- | --- |
| Any execution on Windows | Needs a Windows runner (hosted) or device |
| Windows ARM64 execution | Needs ARM64 Windows hardware |
| macOS/iOS build and run | Needs a macOS runner and Xcode |
| iOS device tests, notarization | Needs an Apple Developer Program membership (paid) and a device |
| Android build | Needs the Android SDK/NDK (free download, not installed here) |
| Android arm64/armv7 execution | Needs an emulator or physical device |
| aarch64/riscv64/s390x execution | Needs qemu (installable) or hardware |
| musl build and run | Needs the musl target and toolchain |
| Embedded TRNG/QRNG, flash, MPU behavior | Needs a board |
| Entropy source assessment | Needs a laboratory (SP 800-90B) |
| 16 KB page-size device behavior | Needs an Android 15+ device or emulator image |
| Power/EM side-channel evaluation | Needs a hardware lab |
| App Store/Play submission | Needs developer accounts and fees |
| Code signing (Apple, Windows) | Needs purchased credentials/certificates |
| HSM/TPM/secure element behavior | Needs the hardware |

None of the second table's items is waived. They are open, and this plan
records "not available" rather than a pass.

## 14. Milestones

| Milestone | Exit criteria |
| --- | --- |
| **M0 Inventory** | This document exists and is indexed; target/artifact matrix, ABI rules, entropy paths, and evidence labels are written; no Cargo, code, registry, or packaging change |
| **M1 Linux packaging** | glibc x86_64 `.a` and `.so.1` with SONAME, version script, pkg-config, CMake config, installed header; static and shared C smoke pass; musl static build passes where the target exists; aarch64/riscv64/s390x cross-builds pass; s390x KAT under qemu when qemu is available; sizes recorded |
| **M2 Windows packaging** | MSVC and MinGW static and DLL builds pass on a Windows runner; DLL exports equal the header; C11/C++17 ABI asserts pass under both compilers; `BCryptGenRandom` entropy wrapper smoke passes; vcpkg port installs and a consumer builds |
| **M3 Apple packaging** | macOS universal `.a` and `.dylib` build and run on both slices; ad-hoc signing verified; notarization dry run documented (credentials external); iOS XCFramework builds; Swift wrapper runs in the simulator; `SecRandomCopyBytes` wrapper tested |
| **M4 Android and WASM** | AAR with arm64-v8a/armeabi-v7a/x86_64; JNI facade runs on the x86_64 emulator; `getrandom`/`SecureRandom` adapter; 16 KB ELF alignment check; wasm32 and wasip1 builds; wasm-bindgen wrapper with WebCrypto/WASI entropy runs under Node/wasmtime |
| **M5 Embedded** | thumbv7em and riscv32imac example firmware with panic handler and linker script builds; qemu smoke runs when qemu is available; TRNG/QRNG callback example; final text/data/bss and worst-case stack recorded; no C ABI claimed |
| **M6 Release engineering** | CI matrix green for every hosted target; reproducible builds checked per target where achievable and the rest documented; per-artifact SBOM and SHA256SUMS; signing/versioning/release checklist; evidence map updated; remaining device and lab gaps listed, not waived |

**No claim until measured.** No platform is described as supported beyond what
its row in the evidence plan proves at that milestone.

## 15. Risks and open questions

### Risks

1. **ABI drift across compilers.** Struct layout, calling convention, and CRT
   differences can break silently. Mitigation: fixed-width ABI, C and C++
   static asserts per compiler, exported-symbol diff, and no 32-bit Windows.
2. **Toolchain target changes.** Tiers, target names (for example
   `wasm32-wasi` to `wasm32-wasip1`), and std availability move. Mitigation:
   pin the toolchain, check `rustup target list` at build time, and record it.
3. **Entropy availability and quality.** `pqcore-platform-std` covers Unix
   and Windows hosts; other targets need a callback; mobile needs host glue; a
   board may have no RNG.
   Mitigation: callback-first design, fail-closed adapters, health tests, and
   no fallback.
4. **Device and paid infrastructure.** Apple signing, Windows certificates,
   phones, and boards are external. Mitigation: mark every such row as
   "device" and never substitute an emulator silently.
5. **Cross-compilation mistaken for execution.** Mitigation: the evidence
   table has separate Build and Execute columns.
6. **Reproducibility on PE/Mach-O and signed artifacts.** Mitigation:
   reproduce unsigned artifacts only and document the rest.
7. **Mobile/store policy and export compliance.** Apple and Google rules
   change. Mitigation: keep integration layers replaceable; treat legal
   determinations as external.
8. **Embedded size and stack.** A 40 KiB module text budget, a 64 KiB stack
   budget, plus DRBG and workspace may not fit a small part. Mitigation:
   measure per board, offer low-memory variants later (`PQC-PORT-005`), and
   fail the link rather than overrun RAM.
9. **WASM host trust.** Entropy is only as good as the host. Mitigation:
   state it, test the callback contract, and make no host-trust claim.
10. **Header/packaging drift.** A stale header or SONAME can ship a wrong ABI.
    Mitigation: cbindgen diff in CI, ABI version check at load, and export
    list checks.
11. **16 KB page size on Android.** Old NDKs produce 4 KB-aligned ELFs that
    fail on newer devices. Mitigation: NDK r28+, `zipalign -P 16` check.

### Open questions

- Which platform is the first *validated operational environment*? The
  scaffold says pick one, not all (`D-P5`); this plan does not decide.
- Is the shared library a supported deliverable, or is static-only enough?
- Which libc matrix is required: glibc only, or glibc plus musl for every
  architecture that supports it?
- Static CRT (`/MT`) or dynamic CRT (`/MD`) on Windows?
- What Android `minSdkVersion` is the floor (28 for `getrandom`, lower with
  `/dev/urandom`)?
- Is a `no_std` C ABI for embedded ever needed, or is the Rust API sufficient?
- What iOS deployment target and simulator policy?
- Is vcpkg the Windows distribution, or Conan, or a plain ZIP SDK?
- Who owns the Apple account, Windows certificate, and Android signing key?
- Does any platform need a `StateStore` implementation, or is persistent
  state always the application's responsibility?
- Does notarization of a bare dylib archive work, or must it ship inside an
  app/bundle?

## 16. References

Reference URLs only; no hashes are pinned because no file was fetched as part
of this plan. Nothing here is a validation source.

```text
Rust platform support   https://doc.rust-lang.org/rustc/platform-support.html
Cargo book              https://doc.rust-lang.org/cargo/
cbindgen                https://github.com/mozilla/cbindgen
pkg-config              https://www.freedesktop.org/wiki/Software/pkg-config/
FHS 3.0                 https://refspecs.linuxfoundation.org/FHS_3.0/fhs/index.html
getrandom(2)            https://man7.org/linux/man-pages/man2/getrandom.2.html
musl libc               https://musl.libc.org/
BCryptGenRandom         https://learn.microsoft.com/en-us/windows/win32/api/bcrypt/nf-bcrypt-bcryptgenrandom
MSVC build docs         https://learn.microsoft.com/en-us/cpp/build/
vcpkg                   https://vcpkg.io/
Apple code signing      https://developer.apple.com/documentation/security/code-signing-services
Apple notarization      https://developer.apple.com/documentation/security/notarizing-macos-software-before-distribution
SecRandomCopyBytes      https://developer.apple.com/documentation/security/secrandomcopybytes(_:_:_:)
XCFramework             https://developer.apple.com/documentation/xcode/creating-a-multi-platform-binary-framework-bundle
Apple privacy manifest  https://developer.apple.com/documentation/bundleresources/privacy_manifest_files
Apple export compliance https://developer.apple.com/documentation/security/complying-with-encryption-export-regulations
Android NDK             https://developer.android.com/ndk/guides
Android 16 KB pages     https://developer.android.com/guide/practices/page-sizes
Android JNI             https://developer.android.com/training/articles/perf-jni
Android Keystore        https://developer.android.com/privacy-and-security/keystore
wasm-bindgen            https://rustwasm.github.io/wasm-bindgen/
Rust and WebAssembly     https://rustwasm.github.io/docs/book/
WebCrypto               https://w3c.github.io/webcrypto/
WASI                    https://wasi.dev/
Node cryptography       https://nodejs.org/api/crypto.html
Embedded Rust book      https://docs.rust-embedded.org/book/
Embedonomicon           https://docs.rust-embedded.org/embedonomicon/
cargo-call-stack        https://github.com/japaric/cargo-call-stack
QEMU                    https://www.qemu.org/
Reproducible builds     https://reproducible-builds.org/docs/
SPDX                    https://spdx.dev/
Sigstore                https://www.sigstore.dev/
minisign                https://jedisct1.github.io/minisign/
SLSA (no claim made)    https://slsa.dev/
```
