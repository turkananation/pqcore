#!/usr/bin/env python3
"""Publish the workspace crates in dependency order.

Reads the workspace graph from `cargo metadata`, drops packages with
`publish = false`, topologically sorts the rest, and runs
`cargo publish -p <crate> --locked` for each. Between crates it waits until the
just-published version is visible in the sparse registry index, and it retries
a publish that failed because the index had not caught up yet.

`--dry-run` runs `cargo publish --dry-run` for every crate instead (nothing is
published, so there is nothing to wait for); `--print-order` only prints the
computed order.
"""

import argparse
import heapq
import json
import subprocess
import sys
import time
import urllib.error
import urllib.request

SPARSE_INDEX = "https://index.crates.io"
INDEX_TIMEOUT_SECONDS = 900
INDEX_POLL_SECONDS = 15
PUBLISH_ATTEMPTS = 5
# Errors cargo reports when a dependency (or the crate itself) is not in the
# registry index yet. Anything else is a real failure and is not retried.
INDEX_LAG_MARKERS = (
    "no matching package named",
    "failed to select a version",
    "is not available in the registry",
)


def cargo_metadata_packages():
    result = subprocess.run(
        ["cargo", "metadata", "--no-deps", "--format-version", "1"],
        text=True,
        capture_output=True,
    )
    if result.returncode != 0:
        sys.stderr.write(result.stderr)
        raise SystemExit("cargo metadata failed")
    return json.loads(result.stdout)["packages"]


def dependency_order(packages):
    """Return the publishable packages in an order that satisfies local deps."""
    publishable = [package for package in packages if package["publish"] != []]
    by_name = {package["name"]: package for package in publishable}
    # A crate can list the same dependency twice (for example normal and dev),
    # so keep one edge per local crate.
    local_dependencies = {
        package["name"]: {
            dependency["name"]
            for dependency in package["dependencies"]
            if dependency.get("path") is not None
        }
        for package in publishable
    }
    for package in publishable:
        for dependency in sorted(local_dependencies[package["name"]]):
            if dependency not in by_name:
                raise SystemExit(
                    f"{package['name']} depends on workspace crate "
                    f"{dependency}, which is publish = false or missing"
                )

    dependents = {name: set() for name in by_name}
    outstanding = {
        name: len(local_dependencies[name]) for name in by_name
    }
    for package in publishable:
        for dependency in local_dependencies[package["name"]]:
            dependents[dependency].add(package["name"])

    ready = [name for name, count in outstanding.items() if count == 0]
    heapq.heapify(ready)
    ordered = []
    while ready:
        name = heapq.heappop(ready)
        ordered.append(by_name[name])
        for dependent in sorted(dependents[name]):
            outstanding[dependent] -= 1
            if outstanding[dependent] == 0:
                heapq.heappush(ready, dependent)

    if len(ordered) != len(by_name):
        cycle = sorted(name for name, count in outstanding.items() if count > 0)
        raise SystemExit(f"dependency cycle among: {', '.join(cycle)}")
    return ordered


def index_versions(name):
    """Return the versions listed in the sparse index entry for `name`."""
    lowered = name.lower()
    if len(lowered) == 1:
        path = f"1/{lowered}"
    elif len(lowered) == 2:
        path = f"2/{lowered}"
    elif len(lowered) == 3:
        path = f"3/{lowered[0]}/{lowered}"
    else:
        path = f"{lowered[:2]}/{lowered[2:4]}/{lowered}"
    request = urllib.request.Request(
        f"{SPARSE_INDEX}/{path}",
        headers={"User-Agent": "pqcore-release-pipeline"},
    )
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            lines = response.read().decode().splitlines()
    except urllib.error.HTTPError as error:
        if error.code == 404:
            return set()
        raise
    return {json.loads(line)["vers"] for line in lines if line.strip()}


def wait_for_index(name, version):
    deadline = time.monotonic() + INDEX_TIMEOUT_SECONDS
    while time.monotonic() < deadline:
        try:
            if version in index_versions(name):
                print(f"{name} {version} is visible in the registry index", flush=True)
                return
        except (urllib.error.URLError, OSError) as error:
            print(f"{name}: index check failed ({error}); retrying", flush=True)
        print(f"{name} {version} not in the index yet; waiting", flush=True)
        time.sleep(INDEX_POLL_SECONDS)
    raise SystemExit(
        f"{name} {version} did not appear in the registry index within "
        f"{INDEX_TIMEOUT_SECONDS}s"
    )


def publish(package, dry_run, workspace_names):
    command = ["cargo", "publish", "-p", package["name"], "--locked"]
    if dry_run:
        command.append("--dry-run")
    for attempt in range(1, PUBLISH_ATTEMPTS + 1):
        print(
            f"$ {' '.join(command)} (attempt {attempt}/{PUBLISH_ATTEMPTS})",
            flush=True,
        )
        result = subprocess.run(command, text=True, capture_output=True)
        sys.stdout.write(result.stdout)
        sys.stderr.write(result.stderr)
        if result.returncode == 0:
            return
        output = result.stdout + result.stderr
        if dry_run and "no matching package named" in output:
            missing = [
                name for name in workspace_names
                if f"no matching package named `{name}`" in output
            ]
            if missing:
                print(
                    f"{package['name']}: dry-run skipped because workspace "
                    f"dependencies are not on crates.io yet ({', '.join(missing)}); "
                    "real publish resolves them in dependency order",
                    flush=True,
                )
                return
        if attempt < PUBLISH_ATTEMPTS and any(
            marker in output for marker in INDEX_LAG_MARKERS
        ):
            print(
                f"{package['name']}: registry index lag; retrying in "
                f"{INDEX_POLL_SECONDS}s",
                flush=True,
            )
            time.sleep(INDEX_POLL_SECONDS)
            continue
        raise SystemExit(f"cargo publish failed for {package['name']}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="run cargo publish --dry-run for every crate instead of publishing",
    )
    parser.add_argument(
        "--print-order",
        action="store_true",
        help="print the computed publish order and exit",
    )
    args = parser.parse_args()

    ordered = dependency_order(cargo_metadata_packages())
    if args.print_order:
        for package in ordered:
            print(f"{package['name']} {package['version']}")
        return

    print("publish order: " + ", ".join(package["name"] for package in ordered), flush=True)
    workspace_names = {package["name"] for package in ordered}
    for package in ordered:
        publish(package, args.dry_run, workspace_names)
        if not args.dry_run:
            wait_for_index(package["name"], package["version"])


if __name__ == "__main__":
    main()
