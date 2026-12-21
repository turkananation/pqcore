#!/usr/bin/env python3
"""Extract RFC 8554 Appendix F and RFC 9858 Appendix A vectors.

Usage:
  extract_rfc.py rfc8554 /path/to/rfc8554.txt
  extract_rfc.py rfc9858 /path/to/rfc9858.txt

The output is a flat `key = hex` record format read by tests/rfc.rs. Values
that wrap across lines are merged; a section's values concatenated in order
form the RFC wire encoding.
"""

import re
import sys

PAGE_NOISE = re.compile(r"^(McGrew, et al\.|Huelsing, et al\.|RFC \d+ )")
HEX = re.compile(r"^[0-9a-fA-F]+$")


def is_hex(word):
    return len(word) >= 2 and len(word) % 2 == 0 and bool(HEX.match(word))


def clean_lines(path):
    lines = []
    for raw in open(path, encoding="utf-8"):
        line = raw.replace("\f", "")
        if PAGE_NOISE.match(line):
            continue
        if line.strip() == "":
            continue
        lines.append(line.rstrip("\n"))
    return lines


def labeled(lines):
    """Returns [(label, hex_value)] with continuation lines merged."""
    fields = []
    for line in lines:
        line = line.split("#", 1)[0].split("|", 1)[0]
        words = line.split()
        if not words:
            continue
        first = words[0]
        if is_hex(first):
            if fields:
                label, value = fields[-1]
                fields[-1] = (label, value + first)
        else:
            value = next((word for word in words[1:] if is_hex(word)), "")
            fields.append((first, value))
    return fields


def values(lines):
    return "".join(value for _, value in labeled(lines) if value)


def section(lines, start_marker, end_markers, include_start=False):
    start = None
    for i, line in enumerate(lines):
        if start_marker in line:
            start = i if include_start else i + 1
            break
    if start is None:
        return []
    end = len(lines)
    for i in range(start, len(lines)):
        if any(marker in lines[i] for marker in end_markers):
            end = i
            break
    return lines[start:end]


def emit(records):
    for name, fields in records:
        print(f"[{name}]")
        for key, value in fields:
            print(f"{key} = {value}")
        print()


def rfc8554(lines):
    records = []
    records.append((
        "rfc8554-case1",
        [
            ("public_key", values(section(lines, "Test Case 1 Public Key", ["Test Case 1 Message"]))),
            ("message", values(section(lines, "Test Case 1 Message", ["Test Case 1 Signature"]))),
            ("signature", values(section(lines, "Test Case 1 Signature", ["Test Case 2 Private Key"]))),
        ],
    ))
    private = [
        value
        for label, value in labeled(section(lines, "Test Case 2 Private Key", ["Test Case 2 Public Key"]))
        if value and label in ("SEED", "I")
    ]
    fields = []
    for index, (label, value) in enumerate(zip(["seed0", "i0", "seed1", "i1"], private)):
        _ = index
        fields.append((label, value))
    fields.append(("public_key", values(section(lines, "Test Case 2 Public Key", ["Test Case 2 Message"]))))
    fields.append(("message", values(section(lines, "Test Case 2 Message", ["Test Case 2 Signature"]))))
    fields.append(("signature", values(section(lines, "Test Case 2 Signature", ["Authors' Addresses"]))))
    records.append(("rfc8554-case2", fields))
    return records


def rfc9858(lines):
    headings = [i for i, line in enumerate(lines) if re.match(r"^A\.\d\.", line)]
    records = []
    for number, start in enumerate(headings, 1):
        end = headings[number] if number < len(headings) else len(lines)
        block = lines[start:end]
        public_start = next(i for i, l in enumerate(block) if "HSS public key" in l)
        private = [
            value
            for label, value in labeled(block[:public_start])
            if value and label in ("SEED", "I")
        ]
        fields = []
        if len(private) >= 2:
            fields.append(("seed0", private[0]))
            fields.append(("i0", private[1]))
        fields.append(("public_key", values(section(block, "HSS public key", ["Figure"]))))
        fields.append(("message", values(section(block, "Message", ["Figure"], include_start=True))))
        fields.append(("signature", values(section(block, "HSS signature", ["Authors' Addresses", "Acknowledg", "References"]))))
        records.append((f"rfc9858-a{number}", fields))
    return records


def main():
    if len(sys.argv) != 3:
        print(__doc__, file=sys.stderr)
        return 2
    kind, path = sys.argv[1], sys.argv[2]
    lines = clean_lines(path)
    records = rfc8554(lines) if kind == "rfc8554" else rfc9858(lines)
    emit(records)
    return 0


if __name__ == "__main__":
    sys.exit(main())
