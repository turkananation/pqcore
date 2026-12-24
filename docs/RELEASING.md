# Releasing PQCore

The release pipeline is [`.github/workflows/release.yml`](../.github/workflows/release.yml),
driven by a `v*` tag or a manual `workflow_dispatch`. It produces the release
inputs and publishes the workspace crates; it is not a validation or
certification claim.

## Jobs

| Job | What it does | Artifact |
| --- | --- | --- |
| `module-cmvp` | `cargo build -p pqcore-module --release --locked`, the full `cargo test -p pqcore-module --release --locked` suite, the `pqcore-ffi` staticlib/cdylib build, the cbindgen header contract, and a C ABI smoke linked against the release static library | `pqcore-module-cmvp`: `libpqcore_ffi.a`, `libpqcore_ffi.so`, `libpqcore_module.rlib`, `include/pqcore.h`, `logs/pqcore-module-tests.log`, `ffi_smoke`, `MANIFEST.txt` (commit, toolchain, SHA-256 sums) |
| `full-build` | `cargo build --workspace --release --locked` and `cargo package --workspace --locked` | `pqcore-crates`: every publishable `target/package/*.crate` |
| `publish` | Publishes the workspace crates in dependency order (or dry-runs them) | none |

The CMVP artifact is an assembly of submission inputs for `pqcore-module` and
the C ABI around it; assembling an actual submission package is a separate
step.

The pipeline produces no signatures, no GitHub release, and no SBOM per
artifact; those remain open items in
[planning/PLATFORMS.md](planning/PLATFORMS.md) release engineering.

## Tag-on-main rule

`publish` only runs for a `v*` tag whose commit is an ancestor of
`origin/main` (`git merge-base --is-ancestor`). A tag on an unmerged branch
fails the job before anything is published. The checkout uses full history so
the comparison is against the real `origin/main`, not a shallow clone.

## Environment approval

`publish` uses the GitHub environment `release`, so a run pauses there until a
required reviewer approves it. Configure the environment (reviewers, optional
deployment branches) in the repository settings. The job runs with
`contents: read` and receives `CARGO_REGISTRY_TOKEN` from repository secrets.

## Dry-run mode

`workflow_dispatch` has a `dry_run` input, default `true`. When set, the
`publish` job runs `cargo publish --dry-run` for every publishable crate
instead of publishing. A tag push always publishes for real (the input only
exists for manual runs), after the tag-on-main check and the approval.

## Publish order

[`scripts/publish-workspace.py`](../scripts/publish-workspace.py) reads
`cargo metadata`, drops `publish = false` packages, topologically sorts the
rest over local dependency edges (including dev-dependencies, which must still
resolve from the registry), and calls `cargo publish -p <crate> --locked`.
Between crates it waits for the new version to appear in the sparse registry
index and retries a publish that fails because the index has not caught up.
`--print-order` shows the order without publishing; `--dry-run` runs the dry
publish path.

## Cutting a release

1. Bump `workspace.package.version` and every `=X.Y.Z` entry under
   `[workspace.dependencies]` in `Cargo.toml`, then `cargo update -w` if the
   lockfile needs it.
2. Merge to `main` with CI green.
3. Tag the merge commit `vX.Y.Z` and push the tag.
4. Let `module-cmvp` and `full-build` pass, approve the `release` environment
   deployment, and let `publish` finish.

Rehearse with a manual run (`dry_run` left at `true`) before tagging.
