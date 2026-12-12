#!/usr/bin/env python3
"""Validate the CI selection and require every selected job to have passed."""

import json
import os
from pathlib import PurePosixPath
import re
import sys


CORE = {"lint", "test", "gfw-sim"}
SECURITY = {
    "codeql", "dependency-assurance", "dudect", "semgrep", "security-assurance",
    "security-sanitizers",
}
PROTOCOL = {"kani", "miri", "formal", "proverif", "gfw-lab", "fuzz-build", "fuzz-smoke", "netem", "relay-teardown"}
SUITES = {"core": CORE, "security": SECURITY, "protocol": PROTOCOL, "all": CORE | SECURITY | PROTOCOL}
FLAGS = {"clippy", "gfw_sim", "gfw_lab", "codeql", "semgrep", "dudect", "dudect_measure",
         "package_smoke", "sanitizers"}
CHOICES = {"scope": {"full", "scoped"}, "core": {"full", "targets", "none"},
           "assurance": {"full", "models", "none"}}
FULL = {**dict.fromkeys(FLAGS, "true"), **dict.fromkeys(CHOICES, "full"),
        "targets": "[]", "semgrep_source_paths": "[]"}
TARGET = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_-]*")
KANI_SHARDS = ("crypto-buffers", "core", "quic-conn", "quic-params")


def pending_shards(reused):
    remaining = [name for name in KANI_SHARDS if f"kani/{name}" not in reused]
    return "" if len(remaining) == len(KANI_SHARDS) else json.dumps(remaining, separators=(",", ":"))


def reusable_checks(outputs):
    checks = {"wiki"}
    if outputs["clippy"] == "true":
        checks.add("clippy")
    if outputs["core"] != "none":
        checks.add("test")
    if outputs["gfw_sim"] == "true":
        checks.add("gfw_sim")
    if outputs["scope"] == "full":
        checks.add("audit")
        checks.update(f"kani/{name}" for name in KANI_SHARDS)
    return checks


def valid_source_path(path):
    return (isinstance(path, str) and path.startswith("src/") and PurePosixPath(path).suffix == ".rs"
            and path.isprintable() and "\\" not in path
            and not any(part in {"", ".", ".."} for part in path.split("/")))


def validate_selection(outputs, event):
    if not isinstance(outputs, dict) or outputs.keys() != FULL.keys():
        raise ValueError("Missing or unexpected CI selection outputs")
    for field in sorted(FLAGS):
        if outputs[field] not in ("true", "false"):
            raise ValueError(f"Invalid CI selection flag {field}")
    for field, choices in CHOICES.items():
        if not isinstance(outputs[field], str) or outputs[field] not in choices:
            raise ValueError(f"Invalid CI selection mode {field}")
    targets = json.loads(outputs["targets"])
    if (not isinstance(targets, list)
            or any(not isinstance(name, str) or not TARGET.fullmatch(name) for name in targets)
            or targets != sorted(set(targets))
            or json.dumps(targets, separators=(",", ":")) != outputs["targets"]
            or bool(targets) != (outputs["core"] == "targets")):
        raise ValueError("Invalid CI target selection")
    raw_sources = outputs["semgrep_source_paths"]
    sources = json.loads(raw_sources)
    if (not isinstance(sources, list) or len(raw_sources.encode("utf-8")) > 4096
            or any(not valid_source_path(path) for path in sources)
            or sources != sorted(set(sources))
            or json.dumps(sources, ensure_ascii=False, separators=(",", ":")) != raw_sources
            or (sources and (event != "pull_request" or outputs["scope"] != "full"))):
        raise ValueError("Invalid Semgrep source selection")
    if ((event != "pull_request" or outputs["scope"] == "full")
            and {**outputs, "semgrep_source_paths": "[]"} != FULL):
        raise ValueError("Full CI selection requires all checks")


def required_jobs(event, base, suite, outputs):
    if event == "push":
        return CORE
    if event == "workflow_dispatch" and suite in SUITES:
        return SUITES[suite]
    if event != "pull_request" or not base:
        raise ValueError("Unexpected CI event, manual suite or PR base branch")

    required = {"dependency-assurance"}
    if outputs["gfw_lab"] == "true":
        required.add("gfw-lab")
    if base not in {"main", "master"}:
        return required
    required.add("lint")
    conditions = {
        "test": outputs["core"] != "none",
        "gfw-sim": outputs["gfw_sim"] == "true",
        "codeql": base == "main" and outputs["codeql"] == "true",
        "semgrep": outputs["semgrep"] == "true",
        "kani": outputs["scope"] == "full",
        "dudect": outputs["dudect"] == "true",
        "security-assurance": outputs["assurance"] != "none",
        "security-sanitizers": outputs["sanitizers"] == "true",
    }
    return required | {name for name, enabled in conditions.items() if enabled}


def verify(checks, event, base, suite):
    all_jobs = SUITES["all"] | {"select"}
    if not isinstance(checks, dict) or checks.keys() != all_jobs:
        raise ValueError("Missing or unexpected CI job results")
    for name in sorted(all_jobs):
        if not isinstance(checks[name], dict) or not isinstance(checks[name].get("outputs"), dict):
            raise ValueError(f"Malformed result for {name}")
    if checks["select"].get("result") != "success":
        raise ValueError("CI selection did not succeed")
    outputs = checks["select"]["outputs"].copy()
    reused = json.loads(outputs.pop("reused", "{}"))
    shards = outputs.pop("kani_shards", "")
    validate_selection(outputs, event)
    required = required_jobs(event, base, suite, outputs)
    if (not isinstance(reused, dict) or not reused.keys() <= reusable_checks(outputs)
            or any(type(run) is not int or run <= 0 for run in reused.values())
            or (reused and (event != "pull_request" or base not in {"main", "master"}))
            or shards != pending_shards(reused)):
        raise ValueError("Invalid CI reuse evidence or incomplete Kani shard selection")
    # Substeps never exempt their parent jobs. Kani may skip only after all
    # four shards have independently succeeded on equivalent inputs.
    required = required.copy()
    if "test" in reused:
        required.remove("test")
    if "gfw_sim" in reused:
        required.remove("gfw-sim")
    if shards == "[]":
        required.remove("kani")
    failures = []
    for name in sorted(SUITES["all"]):
        expected = "success" if name in required else "skipped"
        actual = checks[name].get("result")
        if actual != expected:
            failures.append(f"{name} expected {expected}, got {actual!r}")
    if failures:
        raise ValueError("; ".join(failures))
    return required


def main():
    try:
        required = verify(json.loads(os.environ["CHECKS"]), os.environ["EVENT_NAME"],
                          os.environ.get("BASE_BRANCH", ""), os.environ.get("SUITE", ""))
    except (KeyError, TypeError, ValueError) as error:
        print(f"CI check verification failed: {error}", file=sys.stderr)
        return 1
    print("Selected checks passed: " + ", ".join(sorted(required)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
