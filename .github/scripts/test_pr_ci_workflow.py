"""Exercise the CI workflow's wiring and real shell steps."""

import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
from textwrap import dedent
import tomllib
import unittest

from verify_pr_checks import CORE, FULL, SUITES, validate_selection


ROOT = Path(__file__).resolve().parents[2]
WORKFLOWS = ROOT / ".github/workflows"
POLICY = Path(".github/scripts/select_pr_checks.py")


def ci_jobs():
    body = (WORKFLOWS / "ci-pr.yml").read_text(encoding="utf-8").split("\njobs:\n", 1)[1]
    _, *jobs = re.split(r"^  ([a-z0-9-]+):\n", body, flags=re.MULTILINE)
    return dict(zip(jobs[::2], jobs[1::2]))


def bash_step(job, label):
    for step in re.split(r"^      - ", ci_jobs()[job], flags=re.MULTILINE):
        if step.startswith(label + "\n"):
            return dedent(step.split("        run: |\n", 1)[1])
    raise AssertionError(f"Missing workflow step: {label}")


def bash(script, cwd, env):
    return subprocess.run(
        ["bash", "--noprofile", "--norc", "-eo", "pipefail", "-c", script],
        cwd=cwd, env=env, text=True, capture_output=True, timeout=30,
    )


class PRCIWorkflowTests(unittest.TestCase):
    def test_verifier_receives_all_jobs_and_selection_outputs(self):
        jobs = ci_jobs()
        required = SUITES["all"] | {"select"}
        self.assertEqual(set(jobs), required | {"check-selection"})
        verifier = jobs["check-selection"]
        needs = re.search(r"^    needs:\s*\[([^\]]+)\]", verifier, flags=re.MULTILINE)
        self.assertIsNotNone(needs)
        self.assertCountEqual([job.strip() for job in needs[1].split(",")], required)
        self.assertIn("    if: always()\n", verifier)
        self.assertIn("          CHECKS: ${{ toJSON(needs) }}\n", verifier)
        self.assertIn("          fetch-depth: 2\n", verifier)
        self.assertIn("          BASE_SHA: ${{ github.event.pull_request.base.sha }}\n", verifier)
        outputs = re.findall(r"^      ([a-z_]+): \$\{\{ steps\.select\.outputs\.\1 \}\}$",
                             jobs["select"], flags=re.MULTILINE)
        self.assertCountEqual(outputs, FULL)

    def test_only_synchronized_pr_heads_can_use_history(self):
        jobs = ci_jobs()
        select = jobs["select"]
        guard = select.split("      - id: reuse\n", 1)[1].split("        env:\n", 1)[0]
        self.assertEqual(" ".join(guard.split()),
                         "if: >- github.event_name == 'pull_request' && github.event.action == 'synchronize' && "
                         "github.run_attempt == 1 && (github.base_ref == 'main' || github.base_ref == 'master')")
        self.assertIn("      reused: ${{ steps.reuse.outputs.reused || '{}' }}", select)
        self.assertIn("      kani_shards: ${{ steps.reuse.outputs.kani_shards }}", select)
        self.assertIn("needs.select.outputs.kani_shards != '[]'", jobs["kani"])
        self.assertIn("shards: ${{ needs.select.outputs.kani_shards }}", jobs["kani"])
        for job, key in (("test", "test"), ("gfw-sim", "gfw_sim"), ("lint", "wiki"),
                         ("lint", "clippy"), ("dependency-assurance", "audit")):
            self.assertIn(f"!fromJSON(needs.select.outputs.reused).{key}", jobs[job])

    def test_verifier_uses_base_for_an_unchanged_workflow(self):
        script = bash_step("check-selection", "name: Verify that the selected checks succeeded")
        with tempfile.TemporaryDirectory() as temp:
            repo = Path(temp)
            verifier = repo / ".github/scripts/verify_pr_checks.py"
            workflow = repo / ".github/workflows/ci-pr.yml"
            for path in (verifier, workflow):
                path.parent.mkdir(parents=True)
            workflow.write_text("# Base workflow\n", encoding="utf-8")
            env = {
                **{name: value for name, value in os.environ.items() if not name.startswith("GIT_")},
                "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1",
                "RUNNER_TEMP": temp, "EVENT_NAME": "pull_request",
            }

            def git(*args):
                return subprocess.run(
                    ["git", "-c", "user.name=CI fixture", "-c", "user.email=ci@example.invalid", *args],
                    cwd=repo, env=env, check=True, text=True, capture_output=True, timeout=15,
                ).stdout.strip()

            def commit(message):
                git("add", ".github")
                git("commit", "-qm", message)
                return git("rev-parse", "HEAD")

            git("init", "-q", "--template=")
            bootstrap = commit("before installing verifier")
            verifier.write_text("raise SystemExit(17)\n", encoding="utf-8")
            installed = commit("install base verifier")
            verifier.write_text("print('candidate verifier')\n", encoding="utf-8")
            commit("update candidate verifier")

            established = bash(script, repo, {**env, "BASE_SHA": installed})
            self.assertEqual(established.returncode, 17, established.stderr)
            self.assertEqual(established.stdout, "")
            initial = bash(script, repo, {**env, "BASE_SHA": bootstrap})
            self.assertEqual((initial.returncode, initial.stdout), (0, "candidate verifier\n"), initial.stderr)
            invalid = bash(script, repo, {**env, "BASE_SHA": "a" * 40})
            self.assertNotEqual(invalid.returncode, 0)
            self.assertEqual(invalid.stdout, "")

            workflow.write_text("# Changed workflow interface\n", encoding="utf-8")
            commit("update workflow")
            updated = bash(script, repo, {**env, "BASE_SHA": installed})
            self.assertEqual((updated.returncode, updated.stdout), (0, "candidate verifier\n"), updated.stderr)

    def test_called_workflows_keep_reusable_and_manual_entries(self):
        jobs = ci_jobs()
        for job in sorted(SUITES["all"] - CORE):
            with self.subTest(job=job):
                call = re.search(r"^    uses: \$/\.github/workflows/([a-z0-9-]+\.yml)$",
                                 jobs[job], flags=re.MULTILINE)
                self.assertIsNotNone(call)
                workflow = (WORKFLOWS / call[1]).read_text(encoding="utf-8")
                triggers = re.search(r"^on:\n(.*?)(?=^\w|\Z)", workflow,
                                     flags=re.MULTILINE | re.DOTALL)
                self.assertIsNotNone(triggers)
                self.assertRegex(triggers[1], r"(?m)^  workflow_call:")
                self.assertRegex(triggers[1], r"(?m)^  workflow_dispatch:")

    def test_concurrency_isolates_manual_runs_and_cancels_superseded_prs(self):
        ci = (WORKFLOWS / "ci-pr.yml").read_text(encoding="utf-8")
        called = re.findall(r"^    uses: \$/\.github/workflows/([a-z0-9-]+\.yml)$", ci, re.MULTILINE)
        standalone = ("cargo-deny.yml", "cargo-geiger.yml", "ci-quick.yml", "gitleaks.yml",
                      "osv-scanner.yml", "scorecard.yml", "wiki-sidebar-check.yml", "zizmor.yml")
        suffix = "${{ github.event_name }}-${{ github.event_name == 'workflow_dispatch' && github.run_id || github.ref }}"
        groups = set()
        for name in ["ci-pr.yml", *called, *standalone]:
            with self.subTest(workflow=name):
                workflow = (WORKFLOWS / name).read_text(encoding="utf-8")
                group = re.search(r"^concurrency:\n  group: (.+)\n  cancel-in-progress: true$", workflow, re.MULTILINE)
                self.assertIsNotNone(group)
                self.assertTrue(group[1].endswith(suffix))
                self.assertNotIn(group[1].lower(), groups)
                groups.add(group[1].lower())
                if name == "semgrep.yml":
                    self.assertIn("    needs: project-guards\n    if: ${{ !cancelled() }}\n", workflow)

    def test_selector_uses_base_policy_or_falls_back_without_running_candidate(self):
        script = bash_step("select", "id: select")
        policy = (ROOT / POLICY).read_bytes()
        candidate = b'import os\nfrom pathlib import Path\nPath(os.environ["MARKER"]).touch()\n'
        for state in ("unchanged", "changed", "added", "removed", "reuse-edited", "driver-edited"):
            with self.subTest(state=state), tempfile.TemporaryDirectory() as temp:
                repo = Path(temp) / "repo"
                repo.mkdir()
                selector = repo / POLICY
                selector.parent.mkdir(parents=True)
                docs = repo / "CONTRIBUTING.md"
                docs.write_text("original\n", encoding="utf-8")
                if state != "added":
                    selector.write_bytes(policy)
                reuse = selector.with_name("reuse_pr_checks.py")
                for module in (reuse, selector.with_name("verify_pr_checks.py")):
                    module.write_bytes((ROOT / POLICY.with_name(module.name)).read_bytes())

                scratch = Path(temp) / "runner"
                scratch.mkdir()
                gh = scratch / "gh"
                gh.write_text("#!/bin/sh\necho '{\"workflow_runs\":[]}'\n", encoding="utf-8")
                gh.chmod(0o755)
                output, summary, marker = (scratch / name for name in ("output", "summary", "marker"))
                env = {
                    **{name: value for name, value in os.environ.items() if not name.startswith("GIT_")},
                    "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1",
                    "RUNNER_TEMP": str(scratch), "GITHUB_OUTPUT": str(output),
                    "GITHUB_STEP_SUMMARY": str(summary), "MARKER": str(marker),
                    "PATH": f"{scratch}{os.pathsep}{os.environ['PATH']}", "PYTHONPATH": "",
                    "GITHUB_SERVER_URL": "https://github.com", "GITHUB_REPOSITORY": "example/project",
                    "GITHUB_HEAD_REF": "topic",
                    "EVENT_NAME": "pull_request",
                }

                def git(*args):
                    return subprocess.run(
                        ["git", *args], cwd=repo, env=env, check=True, text=True,
                        capture_output=True, timeout=15,
                    ).stdout.strip()

                git("init", "-q", "--initial-branch=main", "--template=")
                git("config", "user.name", "PR workflow fixture")
                git("config", "user.email", "pr-workflow@example.invalid")
                git("commit", "-qm", "root", "--allow-empty")
                git("add", "--all")
                git("commit", "-qm", "base")
                env["BASE_SHA"] = git("rev-parse", "HEAD")
                git("checkout", "-qb", "topic")
                docs.write_text("topic\n", encoding="utf-8")
                if state in {"changed", "added"}:
                    selector.write_bytes(candidate)
                elif state == "removed":
                    selector.unlink()
                elif state == "reuse-edited":
                    reuse.write_bytes(candidate)
                elif state == "driver-edited":
                    driver = repo / "scripts/wiki_sync/check_sidebar.py"
                    driver.parent.mkdir(parents=True)
                    driver.write_bytes(candidate)
                git("add", "--all")
                git("commit", "-qm", "topic")
                env["HEAD_SHA"] = git("rev-parse", "HEAD")
                git("checkout", "-q", "main")
                git("merge", "-q", "--no-ff", "topic", "-m", "test merge")
                env["MERGE_SHA"] = git("rev-parse", "HEAD")

                checkout = scratch / "checkout"
                git("clone", "-q", "--depth", "2", "--branch", "main", repo.as_uri(), str(checkout))
                self.assertEqual(git("-C", str(checkout), "rev-parse", "--is-shallow-repository"), "true")
                result = bash(script, checkout, env)
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                pairs = [line.split("=", 1) for line in output.read_text(encoding="utf-8").splitlines()]
                selection = dict(pairs)
                self.assertEqual(len(pairs), len(selection))
                validate_selection(selection, "pull_request")
                output.write_text("", encoding="utf-8")
                history = bash(bash_step("select", "id: reuse"), checkout,
                               {**env, "SELECTION": json.dumps(selection)})
                self.assertEqual(history.returncode, 0, history.stderr)
                self.assertEqual(history.stdout, "")
                self.assertEqual(output.read_text(), "reused={}\nkani_shards=\n" if state == "unchanged" else "")
                self.assertFalse(marker.exists(), "untrusted selector executed")
                if state == "unchanged":
                    self.assertEqual(selection["scope"], "scoped")
                    self.assertEqual(selection["core"], "none")
                    self.assertEqual((scratch / "select_pr_checks.py").read_bytes(), policy)
                else:
                    if state in {"changed", "added", "removed"}:
                        self.assertIn("base policy is unavailable or changed", summary.read_text(encoding="utf-8"))
                    self.assertEqual(selection, FULL)

    def test_manual_fuzz_selection_includes_every_target(self):
        result = subprocess.run(
            [sys.executable, "fuzz/ci/select_targets.py", "--mode", "all"], cwd=ROOT, check=True,
            text=True, capture_output=True, timeout=30,
        )
        selection = dict(line.split("=", 1) for line in result.stdout.splitlines())
        manifest = tomllib.loads((ROOT / "fuzz/Cargo.toml").read_text(encoding="utf-8"))
        names = sorted(target["name"] for target in manifest["bin"])
        self.assertEqual(selection["empty"], "false")
        self.assertEqual(json.loads(selection["targets"]), names)
        self.assertEqual(names, sorted(path.stem for path in (ROOT / "fuzz/fuzz_targets").glob("*.rs")))

    def test_targeted_ignored_pass_runs_after_default_failure(self):
        step = bash_step("test", "name: Run selected integration tests and their ignored tests")
        with tempfile.TemporaryDirectory() as temp:
            cargo, log = Path(temp) / "cargo", Path(temp) / "cargo.log"
            cargo.write_text(dedent('''\
                #!/usr/bin/env python3
                import json, os, sys
                with open(os.environ['COMMAND_LOG'], 'a', encoding='utf-8') as out:
                    out.write(json.dumps(sys.argv[1:]) + '\\n')
                sys.exit(0 if '--ignored' in sys.argv else 42)
                '''), encoding="utf-8")
            cargo.chmod(0o755)
            result = bash(step, ROOT, {
                **os.environ, "PATH": f"{temp}{os.pathsep}{os.environ['PATH']}", "COMMAND_LOG": str(log),
                "TEST_TARGETS": json.dumps(["protocol_e2e", "protocol_properties"]),
            })
            self.assertEqual(result.returncode, 42, result.stdout + result.stderr)
            commands = [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines()]
            regular = ["test", "--locked", "--no-fail-fast", "--test", "protocol_e2e", "--test", "protocol_properties"]
            self.assertEqual(commands, [regular, regular + ["--", "--ignored", "--test-threads=1"]])


if __name__ == "__main__":
    unittest.main()
