#!/usr/bin/env python3
"""Reject drift between the descriptive protocol registry and production constants.

This checks documented constants, not statistical camouflage or interoperability.
Behavioral requirements and executed-test evidence have a separate contract ledger.
"""
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[2]
COMMAND = "src/protocol/command.rs"


def registry_value(spec: str, name: str) -> str:
    rows = re.findall(rf"^\|\s*`{name}`\s*\|([^\n]*)$", spec, re.MULTILINE)
    if len(rows) != 1:
        raise ValueError(f"expected one SPEC registry row: {name}")
    value = re.fullmatch(r"\s*`([^`\n]+)`\s*\|\s*", rows[0])
    if value is None:
        raise ValueError(f"malformed SPEC registry row: {name}")
    return value[1]


def check(spec: str, sources: dict[str, str]) -> int:
    checked = 0
    for name in ("CONNECT_RECORD_SIZE_BANDS", "PQ_FLIGHT_RECORD_TARGETS"):
        declaration = re.search(rf"\bconst {name}\b.*?=\s*\[([\d,\s]+)\]",
                                sources[COMMAND], re.DOTALL)
        if declaration is None:
            raise ValueError(f"missing literal production array: {name}")
        expected = [int(n) for n in re.findall(r"\d+", declaration[1])]
        registered = registry_value(spec, name)
        if (re.fullmatch(r"\[[\d,\s]+\]", registered) is None
                or [int(n) for n in re.findall(r"\d+", registered)] != expected):
            raise ValueError(f"SPEC disagrees with {name}: expected {expected}")
        occurrences = re.findall(rf"\b{name}\b[^\n\[]*\[([\d,\s]+)\]", spec)
        if not occurrences:
            raise ValueError(f"undocumented array: {name}")
        for values in occurrences:
            if [int(n) for n in re.findall(r"\d+", values)] != expected:
                raise ValueError(f"SPEC disagrees with {name}: expected {expected}")
        checked += len(occurrences)

    name = "SHAPED_RECORD_SIZE_JITTER"
    declaration = re.search(rf"\bconst {name}\b[^=\n]*=\s*(\d+)", sources[COMMAND])
    registered = registry_value(spec, name)
    if not registered.isdigit():
        raise ValueError(f"malformed SPEC registry bound: {name}")
    values = [*re.findall(rf"\b{name}\s*=\s*(\d+)", spec), registered]
    if declaration is None:
        raise ValueError(f"missing production bound: {name}")
    if any(int(value) != int(declaration[1]) for value in values):
        raise ValueError(f"SPEC disagrees with {name}: expected {declaration[1]}")
    checked += len(values)

    magics = set(re.findall(r'\bconst\s+\w*MAGIC\b[^=\n]*=\s*b"(PX1[A-Z])"',
                            sources[COMMAND]))
    registry = re.findall(r"^\| `(PX1[A-Z])` \| `([0-9A-Fa-f ]+)` \|", spec, re.MULTILINE)
    if len(registry) != len({magic for magic, _ in registry}):
        raise ValueError("duplicate command magic in SPEC registry")
    if not magics or {magic for magic, _ in registry} != magics:
        raise ValueError("SPEC command registry does not match production magics")
    for magic, encoded in registry:
        if bytes.fromhex(encoded) != magic.encode("ascii"):
            raise ValueError(f"incorrect registry hex for {magic}")
    return checked + len(registry)


def main() -> None:
    count = check((ROOT / "SPEC.md").read_text(),
                  {COMMAND: (ROOT / COMMAND).read_text()})
    print(f"Protocol registry: {count} constant/encoding checks passed")


if __name__ == "__main__":
    main()
