#!/usr/bin/env python3
"""Select PR checks from a validated GitHub pull request merge commit."""

from collections.abc import Iterable
from dataclasses import dataclass
import json
import os
from pathlib import Path, PurePosixPath
import re
import subprocess


BOOLEAN_OUTPUTS = (
    "clippy", "gfw_sim", "gfw_lab", "codeql", "semgrep", "dudect", "dudect_measure",
    "package_smoke", "sanitizers",
)
DOCS = {"CONTRIBUTING.md", "CODE_OF_CONDUCT.md", "AI_USAGE.md", "DEPLOYMENT.md"}
PACKAGE_DOCS = {"README.md", "LICENSE", "NOTICE"}
INTEGRATION_TARGETS = {
    "crypto_validation", "protocol_properties", "protocol_e2e", "protocol_carrier",
    "privacy_validation", "safari_h2_settings", "mldsa_acvp", "gfw_simulator",
}
OBJECT_ID = re.compile(r"[0-9a-f]{4,64}")
COMMIT_ID = re.compile(r"[0-9a-f]{40}(?:[0-9a-f]{24})?")
RAW_HEADER = re.compile(r":([0-7]{6}) ([0-7]{6}) ([0-9a-f]{4,64}) ([0-9a-f]{4,64}) ([ADMTUXB])")
SEMGREP_SOURCE_PATHS_MAX_BYTES = 4096


@dataclass(frozen=True)
class Change:
    old_mode: str
    new_mode: str
    old_oid: str
    new_oid: str
    status: str
    path: str


def parse_raw_diff(raw: bytes) -> list[Change]:
    if not raw:
        return []
    records = raw.decode("utf-8").split("\0")
    if records[-1] or len(records) % 2 != 1:
        raise ValueError("incomplete raw diff")
    changes = []
    for header, path in zip(records[:-1:2], records[1::2]):
        match = RAW_HEADER.fullmatch(header)
        if match is None or not path:
            raise ValueError("invalid raw diff record")
        changes.append(Change(*match.groups(), path))
    return changes


def full_plan() -> dict[str, str]:
    return {
        **dict.fromkeys(BOOLEAN_OUTPUTS, "true"),
        "core": "full", "targets": "[]", "assurance": "full", "scope": "full",
        "semgrep_source_paths": "[]",
    }


def safe_modified_paths(changes: Iterable[Change]) -> set[str] | None:
    paths = set()
    for change in changes:
        if (change.status != "M" or change.old_mode != "100644" or change.new_mode != "100644"
                or not OBJECT_ID.fullmatch(change.old_oid) or not OBJECT_ID.fullmatch(change.new_oid)
                or change.old_oid == change.new_oid
                or not change.old_oid.strip("0") or not change.new_oid.strip("0")):
            return None

        path = change.path
        if (path in paths or not path.isprintable() or "\\" in path
                or any(part in {"", ".", ".."} for part in path.split("/"))):
            return None
        paths.add(path)
    return paths


def plan(changes: Iterable[Change]) -> dict[str, str]:
    paths = safe_modified_paths(changes)
    if not paths:
        return full_plan()

    enabled = set()
    targets = set()
    sources = set()
    assurance = "none"
    for path in paths:
        parts = path.split("/")
        suffix = PurePosixPath(path).suffix
        if parts[0] == "src" and len(parts) > 1 and suffix == ".rs":
            sources.add(path)
            continue
        if path in PACKAGE_DOCS:
            enabled.add("package_smoke")
            continue
        if (path in DOCS or (len(parts) == 2 and parts[0] == "ParallaX-DeepWiki" and suffix == ".md")
                or (path.startswith("assets/logo/") and suffix in {".jpg", ".png", ".webp"})):
            continue

        if len(parts) == 2 and parts[0] == "tests" and suffix == ".rs":
            target = parts[1][:-3]
            if target not in INTEGRATION_TARGETS:
                return full_plan()
            enabled.update(("clippy", "codeql", "semgrep", "dudect", "sanitizers"))
            assurance = "full"
            if target == "gfw_simulator":
                enabled.add("gfw_sim")
            else:
                targets.add(target)
        elif path.startswith("ci/gfw-lab/src/") and suffix == ".rs":
            enabled.update(("codeql", "semgrep", "gfw_sim", "gfw_lab"))
            targets.add("gfw_sim_provenance")
        elif (suffix == ".rs"
              and path.startswith(("verification/concurrency/src/", "verification/concurrency/tests/"))):
            enabled.update(("codeql", "semgrep"))
            if assurance == "none":
                assurance = "models"
        elif (path == "verification/sanitizers/native.c"
              or (path.startswith("verification/sanitizers/src/") and suffix == ".rs")):
            enabled.update(("codeql", "semgrep", "sanitizers"))
        else:
            return full_plan()

    if sources:
        selection = full_plan()
        encoded = json.dumps(sorted(sources), ensure_ascii=False, separators=(",", ":"))
        if len(encoded.encode("utf-8")) <= SEMGREP_SOURCE_PATHS_MAX_BYTES:
            selection["semgrep_source_paths"] = encoded
        return selection

    return {
        **{name: str(name in enabled).lower() for name in BOOLEAN_OUTPUTS},
        "core": "targets" if targets else "none",
        "targets": json.dumps(sorted(targets), separators=(",", ":")),
        "assurance": assurance,
        "scope": "scoped",
        "semgrep_source_paths": "[]",
    }


def git(*args: str) -> bytes:
    return subprocess.run(["git", *args], check=True, capture_output=True).stdout


def diff(before: str, after: str) -> list[Change]:
    return parse_raw_diff(git("diff", "--raw", "-z", "--no-abbrev", "--no-relative",
                              "--no-renames", "--no-ext-diff", "--ignore-submodules=none",
                              before, after, "--"))


def select_from_checkout() -> tuple[dict[str, str], str]:
    if os.environ.get("EVENT_NAME") != "pull_request":
        return full_plan(), "Full verification runs outside pull request events."

    base, head, merge = (os.environ.get(name, "") for name in ("BASE_SHA", "HEAD_SHA", "MERGE_SHA"))
    if not all(COMMIT_ID.fullmatch(oid) for oid in (base, head, merge)):
        return full_plan(), "Full verification runs because the pull request commit IDs are incomplete."
    try:
        commit = git("rev-list", "--parents", "-n", "1", "HEAD").decode("ascii").split()
        if commit != [merge, base, head]:
            return full_plan(), "Full verification runs because the checkout does not match the PR merge."
        selection = plan(diff(base, merge))
    except (OSError, ValueError, subprocess.CalledProcessError):
        return full_plan(), "Full verification runs because the PR diff could not be validated."
    if selection["semgrep_source_paths"] != "[]":
        return selection, "Full verification runs with verified source paths for Semgrep."
    if selection["scope"] == "full":
        return selection, "Full verification runs because the diff is empty or outside the known groups."
    return selection, "The diff matched the known groups for scoped verification."


def main() -> None:
    selection, reason = select_from_checkout()
    with Path(os.environ["GITHUB_OUTPUT"]).open("a", encoding="utf-8") as output:
        for name, value in selection.items():
            output.write(f"{name}={value}\n")
    if summary_path := os.environ.get("GITHUB_STEP_SUMMARY"):
        with Path(summary_path).open("a", encoding="utf-8") as summary:
            summary.write(f"### PR check selection\n\n{reason}\n\n")
            summary.write("| Check | Selection |\n| --- | --- |\n")
            for name, value in selection.items():
                if name == "semgrep_source_paths" and value != "[]":
                    value = f"{len(json.loads(value))} selected"
                summary.write(f"| `{name}` | `{value}` |\n")


if __name__ == "__main__":
    main()
