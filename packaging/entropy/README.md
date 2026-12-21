# Entropy wiring per platform

PQCore never falls back to a weaker source. Every adapter either returns the
OS/board CSPRNG bytes or a typed error, and failed output is zeroized.

| Platform | Source of record | Adapter | Verified here |
| --- | --- | --- | --- |
| Linux/macOS/BSD | `/dev/urandom` (OS CSPRNG) | `pqcore-platform-std::OsEntropy` | Executed on Linux; macOS compile-checked |
| Linux `getrandom(2)` | Planned alternative | none | **Not implemented**: the platform crate is `forbid(unsafe_code)` and no safe wrapper exists on the pinned toolchain |
| Windows | `BCryptGenRandom(NULL, buf, len, BCRYPT_USE_SYSTEM_PREFERRED_RNG)` | `pqcore-platform-std::OsEntropy` wrapping `pqcore-entropy::WindowsCsprng` | BCrypt call compiles for x86_64-pc-windows-msvc here and runs on the Windows CI runner; callback contract + zeroize tested on host |
| macOS | `/dev/urandom` or `SecRandomCopyBytes` | `OsEntropy` / `IosCsprng` callback | Compile-checked only |
| iOS | `SecRandomCopyBytes(kSecRandomDefault, ...)` | `pqcore-entropy::IosCsprng` | Compile-checked only; device needed for the real call |
| Android | `getrandom(2)` on API 28+, `/dev/urandom` below, or `SecureRandom` via JNI | `pqcore-entropy::AndroidCsprng` | Compile-checked only. Keystore protects keys/state; it is **not** an entropy source |
| Bare metal | Board TRNG/QRNG callback | `pqcore-platform-baremetal::BoardEntropy` (+ `CheckedEntropy`) | Callback contract tested on host; firmware links for thumbv7em and riscv32imac; a real RNG needs a board |
| wasm browser/Node | `crypto.getRandomValues` | `pqcore-platform-wasm::HostEntropy` | **Executed** in Node for wasm32-unknown-unknown (WebCrypto filled the DRBG seed) |
| WASI | runtime `random_get` | `HostEntropy` or `std` | wasm32-wasip1 built and executed under Node WASI; the harness supplied host entropy through `env`, so `random_get` itself was not the exercised path |

Rules:

- Raw TRNG/QRNG sources go through `pqcore-entropy` health tests and SHAKE256
  conditioning. An OS CSPRNG does not need PQCore conditioning.
- The DRBG instantiation path needs at least 48 bytes: 32 entropy bytes plus a
  16-byte nonce.
- Never seed from time, device identifiers, `Math.random`, or uninitialized
  memory.
- A host (browser, Node, WASI runtime) is trusted for entropy by construction;
  the crate makes no claim that the host is trustworthy.
