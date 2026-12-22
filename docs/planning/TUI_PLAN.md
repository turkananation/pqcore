# TUI plan across the four repositories

Status: approved for implementation (2026-12-22). Host-only tooling; nothing
here enters a `no_std` library crate, the FIPS boundary or the firmware image.

## 1. Verdicts

| Repository | TUI? | Why |
| --- | --- | --- |
| pqcore | No | Every surface is batch (interop matrix, benchmarks, CT counts, stack, gates). Results belong in logs/JSON and CI. Optional: add `--json` output modes. |
| pqverify | Yes | Live golden-vs-observed record stream, a latched first mismatch that must never be overwritten, per-record drill-down, ACVP case tables. |
| pqfoundry | Yes | The ceremony is an interactive state machine: quorum, distinct signers, duplicate rejections, audit chain, irreversible execute. |
| pqfirmware | Host-side only, phase-gated | The device can never host a TUI. A host monitor becomes useful when structured trace exists and is essential for the 72 h HIL soak. |

A TUI is justified only when an operator watches or steers changing state:
long-running/streaming, state transitions matter, drill-down matters, and
interaction changes the outcome. A progress bar or CI log is not a TUI.

## 2. Consoles

### pqverify-console (`crates/pqverify-console`, host-only)

Panes: status header (sources, run state, pairs, rate, transcript digest);
lockstep table (pair, stage, sequence, kind, golden/observed digests, outcome,
first mismatch pinned, later mismatches muted); latch detail (full records,
mismatch kind, index, length direction); source health (records, malformed
lines, EOF/IO); ACVP tab (file, groups, cases, counts, report path); summary
and export.

Flows: attach (`--golden`, `--observed`, `--trace`, `--acvp`), pause/resume,
step one pair, filter by stage/kind, jump to first mismatch, export JSON.
Reader thread + bounded channel; drop oldest under backpressure but never
drop the first mismatch or counters; the simulator never blocks.

### pqfoundry-console (`crates/pqfoundry-console`, host-only)

Panes: ceremony header (policy, state, transcript digest); quorum gauge;
approvals table (signer, role, decision, attestation, duplicate flag); audit
chain (entry, digest, verify status, head); read-only device panel (index
reserve/burn/commit, OTP state, PUF enrolled, CSR digest); typed events.

`finalize` and `execute` need explicit confirmation (`execute` requires typing
the digest prefix). A failed quorum stays `Collecting` and is presented as
"retry allowed", not terminal.

### pqfw-console (`tools/pqfw-console`, independent Rust workspace)

Panes: boot timeline (`BootRom -> Stage1 -> Stage2 -> Application` plus FIPS
events); fault latches and dual-rail agreement; MMIO watch (tamper W1C,
zeroize strobe, watchdog, doorbells); rings (head/tail, occupancy, CRC/replay
errors); stack high-water vs 64 KiB; test results; HIL soak counters with the
72 h AND 100k-vector exit criteria.

Firmware stays C++17/MISRA-oriented; no UI dependency enters the C++ tree.
Trace emission is host-only (`PQFW_HOST_TRACE`), and the production ELF must
contain no trace symbols.

## 3. Shared contract: `pqtrace` v1 JSONL

One JSON object per line: `v`, `ts`, `repo`, `source`, `stream`, `seq`,
`level`, `kind`, `fields`, optional `digest`. Rules:

- No secrets ever: keys, PUF/OTP contents, approvals, attestations, DRBG
  state or seeds are forbidden; digests and counts only. A redaction test
  enforces it.
- One event per line, UTF-8, bounded (4 KiB) with an explicit truncation
  marker.
- `seq` gaps and unknown `kind`s are surfaced, not silently dropped.
- A binary `TraceRecord` maps to `kind: "checkpoint"`; the binary form stays
  canonical for golden-vs-observed comparison.

Per-repo frontends in v1. Extract a `pqconsole-kit` only after real
duplication; never make a crypto repo depend on a UI crate.

## 4. Stack

**ratatui + crossterm** (MIT) for every console. Rejected: cursive (weaker
headless testing), egui (needs a display; ATE/HIL hosts are headless), Python
Textual (duplicates parsing or adds a runtime).

## 5. Non-negotiable rules

- **Headless first:** every TUI has a plain renderer used by CI; the TUI is a
  skin over the same state model.
- Keyboard-only, `NO_COLOR`, ASCII glyph mode, status by word not colour.
- Non-TTY: never enter raw/alternate screen; print line-oriented output and
  exit nonzero on mismatch.
- Console crates are host-only, outside `no_std` targets, Miri/Kani sets and
  size budgets.
- Reader threads use bounded channels; producers are never blocked.

## 6. Roadmap

| Phase | Work | Exit criteria |
| --- | --- | --- |
| P0 | `pqtrace` spec + headless/JSON outputs | fixtures round-trip; no TUI dependency in crypto repos |
| P1 | pqverify console (read-only) | reducer tests; TestBackend frames at 80x24/120x40; PTY test; headless output identical to `Report` |
| P2 | pqfoundry ceremony console | ceremony e2e replayed through the reducer; duplicate/quorum/policy/audit snapshots; headless exit codes |
| P3 | pqfirmware host monitor | boot transcript matches `BootChain`; injected fault latched; production ELF has no trace symbols |
| P4 | HIL soak mode | fake-clock accelerated soak; counters never regress; explicit "not yet HIL-validated" |
| P5 | optional shared kit / pqcore artifact viewer | justified by a real duplication diff; pqcore gains no UI dependency |

Current implementation slice: **P0 + P1**.

## 7. Test strategy

Pure reducer unit tests; ratatui `TestBackend` semantic snapshots (labels and
row text, not whole frames); headless CLI tests with `TERM=dumb`; PTY lifecycle
tests gated on `/dev/ptmx` (raw mode and alternate screen restored on panic via
a panic hook and RAII guard); fuzzing of record/JSONL parsers; end-to-end with a
scripted fixture producer.

## 8. Risks

Hidden failures behind a pretty UI (mitigate: headless renderer is the source
of truth, export full log); simulator stalls (bounded channel, drop oldest);
terminal left in raw mode (panic hook + RAII + PTY test); snapshot brittleness
(assert semantic text); dependency creep in pqcore (no TUI there); secrets in
traces (schema rule + redaction test); scope creep into an IDE (read-only
first, add panes only when a user task demands).
