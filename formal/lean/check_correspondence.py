#!/usr/bin/env python3
"""Reject unreviewed changes to production Rust regions mapped to Lean proofs."""

import json
from pathlib import Path
import re
import runpy
import sys


DIRECTORY = Path(__file__).resolve().parent
ROOT = DIRECTORY.parents[1]
MANIFEST = DIRECTORY / "source_contracts.json"
SOURCE_TOOLS = runpy.run_path(str(ROOT / "verification/proverif/run.py"))
source_span = SOURCE_TOOLS["source_span"]
sha256 = SOURCE_TOOLS["sha256"]
MODELS = ("Records.lean", "Policy.lean")


def load_manifest(root, manifest):
    groups = json.loads(manifest.read_text())
    theorem_names = {model: set() for model in MODELS}
    region_ids = set()
    for group, entry in groups.items():
        model = entry["model"]
        if model not in theorem_names or not entry["theorems"] or not entry["regions"]:
            raise ValueError(f"Incomplete correspondence group: {group}")
        for theorem in entry["theorems"]:
            if theorem in theorem_names[model]:
                raise ValueError(f"Duplicate Lean theorem: {model}:{theorem}")
            theorem_names[model].add(theorem)
        for region in entry["regions"]:
            identifier = region["id"]
            if identifier in region_ids:
                raise ValueError(f"Duplicate source region: {identifier}")
            region_ids.add(identifier)

    for model, names in theorem_names.items():
        lean = (root / "formal/lean" / model).read_text()
        expected = set(re.findall(r"^#print axioms (\w+)$", lean, flags=re.MULTILINE))
        if not expected or names != expected:
            missing = ", ".join(sorted(expected - names)) or "none"
            extra = ", ".join(sorted(names - expected)) or "none"
            raise ValueError(f"Theorem mapping differs in {model} (missing {missing}, extra {extra})")
    return groups


def check_source_contracts(root=ROOT, manifest=MANIFEST):
    """Check every mapped region byte-for-byte before accepting the Lean/Rust evidence."""
    root = root.resolve()
    sources = {}
    changes = []
    checked = []
    for group, entry in load_manifest(root, manifest).items():
        for region in entry["regions"]:
            identifier = region["id"]
            try:
                relative = Path(region["path"])
                source = (root / relative).resolve()
                source.relative_to(root / "src")
                if source.suffix != ".rs":
                    raise ValueError("a contract must name a production Rust source")
                if source not in sources:
                    sources[source] = source.read_text()
                digest = sha256(source_span(sources[source], region).encode())
                if digest != region["sha256"]:
                    raise ValueError(f"expected {region['sha256']}, observed {digest}")
            except (OSError, ValueError) as error:
                changes.append(f"{identifier} [{entry['model']} / {group}]: {error}")
            else:
                checked.append(identifier)
    if changes:
        raise ValueError("Lean/Rust source review required:\n" + "\n".join(changes))
    return checked


def main():
    try:
        checked = check_source_contracts()
    except (OSError, ValueError, KeyError) as error:
        print(error, file=sys.stderr)
        return 1
    print(f"Lean/Rust reviewed correspondence: {len(checked)} Rust regions matched")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
