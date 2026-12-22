#!/usr/bin/env python3
"""Cross-check the CSR stub register map against register_schema.toml.

Usage:
    python3 hw/rtl/check_csr_map.py [path/to/register_schema.toml]

The default schema path assumes pqcore and pqforge_hal are sibling
checkouts. Exit status is 0 on a match, 1 on drift, 2 when the schema file
is missing. This checks offsets and policy constants only; it is not a
simulation.
"""

import re
import sys
import tomllib
from pathlib import Path

RTL_PATH = Path(__file__).with_name("pqforge_csr.sv")
DEFAULT_SCHEMA = (
    Path(__file__).resolve().parents[3] / "pqforge_hal" / "register_schema.toml"
)

# Schema register name -> RTL address localparam. Most names are mechanical,
# these are not.
ADDR_NAMES = {
    "CSR_CTRL": "ADDR_CTRL",
    "CSR_STATUS": "ADDR_STATUS",
    "CSR_IRQ": "ADDR_IRQ",
    "CSR_IRQ_ENABLE": "ADDR_IRQ_ENABLE",
    "CSR_COMMAND": "ADDR_COMMAND",
    "CSR_ERROR": "ADDR_ERROR",
    "CSR_SEQUENCE": "ADDR_SEQUENCE",
    "CSR_DESCRIPTOR_ADDR": "ADDR_DESCRIPTOR_ADDR",
    "CSR_COMPLETION_ADDR": "ADDR_COMPLETION_ADDR",
    "TAMPER_STATUS": "ADDR_TAMPER_STATUS",
    "ZEROIZE_TRIGGER": "ADDR_ZEROIZE_TRIGGER",
    "WATCHDOG_KICK": "ADDR_WATCHDOG_KICK",
    "FAULT_INJECT_DIAG": "ADDR_FAULT_INJECT",
    "H2D_HEAD_DOORBELL": "ADDR_H2D_HEAD",
    "H2D_TAIL_DOORBELL": "ADDR_H2D_TAIL",
    "CSR_VERSION": "ADDR_VERSION",
}

# Schema policy constant -> RTL localparam.
CONSTANT_NAMES = {
    "ZEROIZE_TRIGGER_MAGIC": "ZEROIZE_TRIGGER_MAGIC",
    "WATCHDOG_KICK_SEQ0": "WATCHDOG_KICK_SEQ0",
    "WATCHDOG_KICK_SEQ1": "WATCHDOG_KICK_SEQ1",
    "TAMPER_SOURCE_MASK": "TAMPER_SOURCE_MASK",
    "FAULT_INJECT_UNLOCK_MAGIC": "FAULT_INJECT_UNLOCK_MAGIC",
}

# Stub-only extension; must stay outside every schema-defined register.
CAPABILITIES_OFFSET = 0x0F8


def hex_value(text):
    return int(text.replace("_", ""), 16)


def parse_rtl(text):
    addresses = {
        name: hex_value(value)
        for name, value in re.findall(
            r"localparam logic \[11:0\] (ADDR_\w+)\s*=\s*12'h([0-9A-Fa-f_]+);", text
        )
    }
    constants = {
        name: hex_value(value)
        for name, value in re.findall(
            r"localparam logic \[\d+:0\]\s+(\w+)\s*=\s*\d+'h([0-9A-Fa-f_]+);", text
        )
    }
    parameters = {
        name: hex_value(value)
        for name, value in re.findall(
            r"parameter logic \[\d+:0\] (\w+)\s*=\s*\d+'h([0-9A-Fa-f_]+)", text
        )
    }
    return addresses, constants, parameters


def main(argv):
    schema_path = Path(argv[1]) if len(argv) > 1 else DEFAULT_SCHEMA
    if not schema_path.is_file():
        print(f"error: register schema not found: {schema_path}", file=sys.stderr)
        return 2

    schema = tomllib.loads(schema_path.read_text())
    addresses, constants, parameters = parse_rtl(RTL_PATH.read_text())
    failures = []
    checked = 0

    csr_window = next(w for w in schema["windows"] if w["name"] == "csr")
    if csr_window["offset"] != 0 or csr_window["size"] != 0x1000:
        failures.append(
            f"csr window is offset {csr_window['offset']:#x} size {csr_window['size']:#x}, "
            "expected offset 0 size 0x1000"
        )
    checked += 1

    schema_offsets = set()
    for register in schema["registers"]:
        if register["window"] != "csr":
            continue
        schema_offsets.add(register["offset"])
        addr_name = ADDR_NAMES.get(register["name"])
        if addr_name is None:
            failures.append(f"no RTL address localparam mapped for {register['name']}")
            continue
        actual = addresses.get(addr_name)
        if actual != register["offset"]:
            failures.append(
                f"{register['name']}: RTL {addr_name}={actual!r} "
                f"schema={register['offset']:#05x}"
            )
        checked += 1

    if CAPABILITIES_OFFSET in schema_offsets:
        failures.append(
            f"stub CAPABILITIES offset {CAPABILITIES_OFFSET:#05x} collides with a schema register"
        )
    if addresses.get("ADDR_CAPABILITIES") != CAPABILITIES_OFFSET:
        failures.append("RTL ADDR_CAPABILITIES does not match the documented stub extension")
    checked += 2

    accelerator = schema["accelerator"]
    for field, parameter in (
        ("abi_version", "ABI_VERSION"),
        ("hardware_id", "HARDWARE_ID"),
    ):
        expected = accelerator[field]
        actual = parameters.get(parameter)
        if actual != expected:
            failures.append(f"{parameter}: RTL {actual!r} schema {expected!r}")
        checked += 1

    for constant in schema["constants"]:
        rtl_name = CONSTANT_NAMES.get(constant["name"])
        if rtl_name is None:
            continue
        actual = constants.get(rtl_name)
        if actual != constant["value"]:
            failures.append(f"{rtl_name}: RTL {actual!r} schema {constant['value']:#010x}")
        checked += 1

    if failures:
        for failure in failures:
            print(f"FAIL {failure}", file=sys.stderr)
        return 1
    print(f"PASS: {checked} register-map items match {schema_path.name}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
