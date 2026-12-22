#!/usr/bin/env python3
"""Source hygiene check for production code.

Checks every Rust source file under crates/ except test, bench and example
directories and items guarded by #[cfg(test)]. Production code may not use
panicking constructs (unwrap/expect/panic!/todo!/unimplemented!/unreachable!).
Test code is allowed to use them.

Lint suppressions are limited to a reviewed allowlist of Clippy style and
complexity lints. Any rustc lint suppression (unsafe_code, dead_code, unused_*,
warnings, ...) or any other Clippy lint requires a code change or an explicit
review of this list.
"""

from __future__ import annotations

import pathlib
import re
import sys

PANIC = re.compile(
    r"\.unwrap(_unchecked)?\(|\.expect\(|\b(panic|todo|unimplemented|unreachable)!"
)

# Reviewed suppressions: complexity/style lints on hot-path cryptographic code
# where the alternative is slower indexing (indexing_slicing), an artificial
# parameter struct (too_many_arguments), or splitting a single algorithm step
# (too_many_lines). These do not suppress safety or correctness diagnostics.
ALLOWED_LINTS = {
    "clippy::arithmetic_side_effects",
    "clippy::as_conversions",
    "clippy::indexing_slicing",
    "clippy::large_const_arrays",
    "clippy::should_implement_trait",
    "clippy::too_many_arguments",
    "clippy::too_many_lines",
    "clippy::type_complexity",
}

SKIP_DIRS = {"tests", "benches", "examples", "target"}


def strip_comments(text: str) -> str:
    lines = []
    for line in text.splitlines():
        # Strip // comments outside string literals is overkill for this check;
        # a conservative split at // avoids false positives on doc comments.
        idx = line.find("//")
        lines.append(line if idx < 0 else line[:idx])
    return "\n".join(lines)


def strip_cfg_test(text: str) -> str:
    out = []
    index = 0
    pattern = re.compile(r"#\[cfg\(test\)\]")
    while True:
        match = pattern.search(text, index)
        if not match:
            out.append(text[index:])
            break
        out.append(text[index : match.start()])
        cursor = match.end()
        depth = 0
        saw_brace = False
        while cursor < len(text):
            ch = text[cursor]
            if ch == "{":
                depth += 1
                saw_brace = True
            elif ch == "}":
                depth -= 1
                if saw_brace and depth == 0:
                    cursor += 1
                    break
            elif ch == ";" and not saw_brace:
                cursor += 1
                break
            cursor += 1
        index = cursor
    return "".join(out)


def parse_allow_lints(text: str) -> list[tuple[int, str]]:
    found = []
    pattern = re.compile(r"#!?\[allow\(")
    for match in pattern.finditer(text):
        cursor = match.end()
        depth = 1
        start = cursor
        while cursor < len(text) and depth > 0:
            if text[cursor] == "(":
                depth += 1
            elif text[cursor] == ")":
                depth -= 1
            cursor += 1
        body = text[start : cursor - 1]
        line = text.count("\n", 0, match.start()) + 1
        for name in re.findall(r"[A-Za-z_][A-Za-z0-9_]*(?:::[A-Za-z_][A-Za-z0-9_]*)?", body):
            if name in {"reason", "expect", "allow"}:
                continue
            found.append((line, name))
    return found


def main() -> int:
    root = pathlib.Path(__file__).resolve().parent.parent
    status = 0
    checked = 0
    for path in sorted((root / "crates").rglob("*.rs")):
        if SKIP_DIRS.intersection(path.relative_to(root).parts):
            continue
        checked += 1
        raw = path.read_text()
        body = strip_comments(strip_cfg_test(raw))
        for number, line in enumerate(body.splitlines(), 1):
            if PANIC.search(line):
                print(f"{path.relative_to(root)}:{number}: panicking construct: {line.strip()}", file=sys.stderr)
                status = 1
        for line, lint in parse_allow_lints(strip_cfg_test(raw)):
            if lint not in ALLOWED_LINTS:
                print(
                    f"{path.relative_to(root)}:{line}: lint suppression `{lint}` is not in the reviewed allowlist",
                    file=sys.stderr,
                )
                status = 1
    if status == 0:
        print(
            f"hygiene check: passed ({checked} production source files; no panicking constructs, "
            "only reviewed Clippy suppressions)"
        )
    return status


if __name__ == "__main__":
    raise SystemExit(main())
