"""Reuse completed checks from recent runs of this PR, never PR-written cache files."""

from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import re
import subprocess
from urllib.parse import urlencode

from select_pr_checks import COMMIT_ID, DOCS, PACKAGE_DOCS, diff, git, plan, safe_modified_paths
from verify_pr_checks import KANI_SHARDS, pending_shards, reusable_checks


LINT = "lint (fmt + clippy)"
WIKI = "Check wiki conversion and sidebar"
AUDIT = "dependency-assurance / report new cargo-vet audit debt"
PROOF = "Verify complete inventory and run assigned proof harnesses"


def equivalent_checks(changes, previous, current):
    """Intersect the two plans with the checks unaffected by *every* edit."""
    paths = safe_modified_paths(changes)
    if paths is None:
        return set()
    checks = reusable_checks(previous) & reusable_checks(current)
    for path in paths:
        if path in DOCS | PACKAGE_DOCS or re.fullmatch(r"ParallaX-DeepWiki/[^/]+\.md", path):
            checks.discard("wiki")
        elif (path in {"formal/COVERAGE.md", "formal/README.md"}
              or re.fullmatch(r"tests/test_[a-z0-9_]+\.py", path)
              or re.fullmatch(r"assets/logo/.+\.(jpg|png|webp)", path)):
            # Maintenance still runs, including the formal coverage ledger.
            continue
        elif path.startswith(("src/", "tests/", "ci/gfw-lab/src/", "verification/concurrency/",
                              "verification/sanitizers/src/")) and path.endswith(".rs"):
            # Content-only edits cannot change Cargo target discovery or audit stores.
            checks &= {"wiki", "audit"}
        else:
            return set()
    if any(previous[key] != current[key] for key in ("core", "targets")):
        checks.discard("test")
    if (previous["core"] == "full") != (current["core"] == "full"):
        checks.discard("gfw_sim")  # The full test job owns the ignored simulator tests.
    return checks


def api(path):
    return json.loads(subprocess.run(
        ["gh", "api", f"repos/{os.environ['GITHUB_REPOSITORY']}/{path}"],
        check=True, capture_output=True, timeout=8,
    ).stdout)


def branch_runs(cutoff):
    # GitHub caps filtered workflow searches at 1,000 results.
    for page in range(1, 11):
        query = urlencode({"event": "pull_request", "branch": os.environ["GITHUB_HEAD_REF"],
                           "created": cutoff.strftime(">=%Y-%m-%dT%H:%M:%SZ"), "per_page": 100, "page": page})
        runs = api(f"actions/workflows/ci-pr.yml/runs?{query}")["workflow_runs"]
        yield from sorted(runs, key=lambda item: item["run_number"], reverse=True)
        if len(runs) < 100:
            return


def recent_runs():
    cutoff = datetime.now(timezone.utc) - timedelta(hours=24)
    seen = set()
    for run in branch_runs(cutoff):
        if (run["run_number"] >= int(os.environ["GITHUB_RUN_NUMBER"])
                or run["event"] != "pull_request" or run["path"] != ".github/workflows/ci-pr.yml"
                or datetime.fromisoformat(run["created_at"]) < cutoff):
            continue
        # head_sha is the contributor's tip. The local reusable workflows record
        # the synthetic merge SHA actually tested, even on a cancelled run.
        refs = {(item["ref"], item["sha"]) for item in run.get("referenced_workflows", [])}
        if len(refs) != 1:
            continue
        ref, merge = refs.pop()
        if ref == os.environ["GITHUB_REF"] and COMMIT_ID.fullmatch(merge) and run["id"] not in seen:
            seen.add(run["id"])
            yield merge, run
            if len(seen) == 6:
                return


def outcomes(run, selection):
    """Return actual executions. A skipped job/step never refreshes a hit."""
    run_id, attempt = run["id"], run["run_attempt"]
    data = api(f"actions/runs/{run_id}/attempts/{attempt}/jobs?per_page=100")
    jobs = {job["name"]: job for job in data["jobs"]}
    if len(jobs) != data["total_count"] or any(
        job["run_id"] != run_id or job["run_attempt"] != attempt or job["head_sha"] != run["head_sha"]
        for job in data["jobs"]
    ):
        raise ValueError("Incomplete or ambiguous job history")

    def executed(key, name, *steps):
        job = jobs.get(name)
        if not job or job["conclusion"] == "skipped":
            return
        results = {step["name"]: step["conclusion"] for step in job["steps"]}
        if key in {"wiki", "clippy"} and all(results.get(step) == "skipped" for step in steps):
            return
        passed = all(results.get(step) == "success" for step in steps)
        if (job["conclusion"] in {None, "cancelled"} and not passed
                and all(results.get(step) in {None, "cancelled", "skipped", "success"} for step in steps)):
            # An interrupted attempt supplies no evidence in either direction.
            return
        # Wiki finishes before any compilation; a subsequent cancellation
        # of the lint job does not undo that independently completed step.
        yield key, passed and (key == "wiki" or (
            job["status"] == "completed" and job["conclusion"] == "success"))

    yield from executed("wiki", LINT, WIKI)
    yield from executed("clippy", LINT, "cargo fmt --check", "cargo clippy --all-targets -- -D warnings")
    yield from executed("audit", AUDIT, "Report audit debt introduced by this change")
    if selection["core"] == "full":
        yield from executed("test", "test", "cargo test (lib, bins, all integration tests except gfw_simulator)",
                            "cargo test -- --ignored (loopback integration)")
    else:
        yield from executed("test", "test", "Run selected integration tests and their ignored tests")
    simulator = ["cargo test --test gfw_simulator"]
    if selection["core"] != "full":
        simulator.append("Run ignored simulator tests when the full test job does not")
    yield from executed("gfw_sim", "gfw-sim", *simulator)
    for shard in KANI_SHARDS:
        yield from executed(f"kani/{shard}", f"kani / kani ({shard})", PROOF)


def lookup():
    base, head, merge = (os.environ[key] for key in ("BASE_SHA", "HEAD_SHA", "MERGE_SHA"))
    if git("rev-list", "--parents", "-n", "1", "HEAD").decode().split() != [merge, base, head]:
        return {}
    current = plan(diff(base, merge))
    if current != json.loads(os.environ["SELECTION"]):
        return {}
    runs = list(recent_runs())
    if not runs:
        return {}
    # Fetch trees only, in one request. Never check out a historical revision.
    subprocess.run(["git", "fetch", "--no-tags", "--no-recurse-submodules", "--no-write-fetch-head",
                    "--filter=blob:none", "--depth=1", "origin", *(sha for sha, _ in runs)],
                   check=True, capture_output=True, timeout=15)
    reused = {}
    pending = reusable_checks(current)
    for sha, run in runs:
        # The fetched commits are shallow, so read their original parent headers.
        headers = git("cat-file", "commit", sha).split(b"\n\n", 1)[0].decode()
        if re.findall(r"^parent (.+)$", headers, re.MULTILINE) != [base, run["head_sha"]]:
            continue
        previous = plan(diff(base, sha))
        changes = diff(sha, merge)
        eligible = pending & equivalent_checks(changes, previous, current)
        if changes and eligible - {"wiki", "audit"}:
            # A PR may itself have added an include or fixture read on an
            # otherwise independent document. Treat even literal mentions as inputs.
            names = sorted({Path(change.path).name for change in changes})
            match = subprocess.run(
                ["git", "grep", "-qF", *(arg for name in names for arg in ("-e", name)),
                 "HEAD", "--", "*.rs", "Cargo.toml", "*/Cargo.toml"], timeout=8,
            )
            if match.returncode != 1:
                eligible &= {"wiki", "audit"}
        if not eligible:
            continue
        for key, passed in outcomes(run, previous):
            if key in eligible:
                # Never look past a newer failed execution for the same inputs.
                pending.remove(key)
                if passed:
                    reused[key] = run["id"]
        if not pending:
            break
    return reused


def main():
    try:
        reused = lookup()
    except (OSError, subprocess.SubprocessError, KeyError, TypeError, ValueError) as error:
        print(f"History unavailable ({type(error).__name__}); running the original selection.")
        reused = {}
    with Path(os.environ["GITHUB_OUTPUT"]).open("a", encoding="utf-8") as output:
        output.write(f"reused={json.dumps(reused, separators=(',', ':'))}\n")
        output.write(f"kani_shards={pending_shards(reused)}\n")
    with Path(os.environ["GITHUB_STEP_SUMMARY"]).open("a", encoding="utf-8") as summary:
        summary.write("### Reused PR checks\n\n")
        url = f"{os.environ['GITHUB_SERVER_URL']}/{os.environ['GITHUB_REPOSITORY']}/actions/runs"
        for key, run in sorted(reused.items()):
            summary.write(f"- `{key}` from [run {run}]({url}/{run})\n")
        if not reused:
            summary.write("No matching completed checks. Running the selection above.\n")


if __name__ == "__main__":
    main()
