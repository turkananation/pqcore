# Integration decisions (locked 2026-12-21)

Answers from the owner to the 20-question decision set for the pqcore / pqverify /
pqforge_hal / pqfoundry / pqfirmware roadmap. Tradeoffs are recorded so later
changes are deliberate.

| # | Decision | Choice | Tradeoff accepted |
| --- | --- | --- | --- |
| 1 | Durable stateful-signature index | `pqfoundry` owns state | Single durable authority; `pqcore-lms`/`pqcore-xmss` may sign only with a reservation token, so foundry unavailability blocks signing rather than risking reuse |
| 2 | Key-handle namespace | New shared ABI crate | One neutral namespace and versioning burden for all layers |
| 3 | Status/error numbers | New shared status registry | One migration across the four colliding ABIs, then stable values |
| 4 | Entropy entry | FFI callback into `pqcore-entropy` adapters | Platform supplies raw bytes; health tests and policy stay in Rust |
| 5 | FIPS 140-3 module boundary | Deferred until FPGA prototype | Keeps options open, but the certification timeline moves later and boundary-sensitive design must stay flexible |
| 6 | Certification start | After FPGA prototype | Evidence from real hardware before lab spend |
| 7 | pqverify integration | Hybrid: files at release, FFI at runtime | Runtime coupling plus signed evidence bundles |
| 8 | pqfirmware scope | SIM + FPGA + ASIC | Full path reserved; only SIM can be built now |
| 9 | Firmware standard | MISRA C++:2023 | Newest rule set; tool support must be checked |
| 10 | pqcore-to-HAL interface | Hybrid registers + descriptor queue | More bring-up complexity for scalability |
| 11 | ML-KEM/ML-DSA over C ABI | Export all services | Larger permanent ABI surface; every export needs docs, layout tests, fuzzing, and versioning |
| 12 | Platform matrix | Linux, Windows, macOS, iOS, Android, bare metal, WASM | Broad support and device-lab cost; only Linux/WASM execute here today |
| 13 | Firmware algorithms | All seven, including FrodoKEM | Firmware must enforce the non-approved boundary and stay within device size budgets |
| 14 | Non-approved isolation | Separate crates + build features | Module builds physically exclude them; packaging complexity |
| 15 | Interop peers | OpenSSL, BoringSSL, AWS-LC, wolfCrypt, Dart pqcrypto | Availability varies by host; missing peers are recorded, never faked |
| 16 | Masking | Research after certification | Masked datapath remains reserved and rejected until then |
| 17 | Deployment targets | Server/HSM, embedded, mobile, cloud, desktop | No single optimization target |
| 18 | Anti-rollback anchor | All per platform (secure element/OTP, TPM, journaled HMAC) | Consistent safety with platform-specific implementations |
| 19 | Next decision gate | M1 interfaces and ABI | The cheapest point to fix the surface |

## Immediate M1 backlog

1. Create the shared ABI crate: key handles, status registry, and version rule.
2. Define the reservation-token protocol between `pqfoundry` and `pqcore-lms`/`pqcore-xmss`.
3. Define the entropy callback contract and its error/zeroization semantics.
4. Export every ML-KEM/ML-DSA service with generated headers, layout asserts, ABI tests, and fuzz coverage.
5. Split non-approved algorithms behind separate crates/features and verify a module build excludes them.
6. Stand up the interop matrix with all five peers, recording unavailable ones with reasons.
7. Start the `pqfirmware` SIM skeleton under MISRA C++:2023 with static analysis.
8. Keep the design vendor-neutral; no silicon partner names in code or documentation.

## Standing boundaries

No FIPS certification, ACVP certificate, speedup, or side-channel resistance is
claimed. Registry rows remain `draft`. Masked representations remain rejected.
Real hardware and device testing remain unverifiable in this environment.
