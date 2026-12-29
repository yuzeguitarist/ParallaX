"""Exercise result reuse against real shallow Git merges and Actions job records."""

from contextlib import chdir
from dataclasses import replace
from datetime import datetime, timezone
import itertools
import json
import os
import subprocess
import unittest
from unittest.mock import patch

import reuse_pr_checks as reuse
from select_pr_checks import full_plan, plan
from test_select_pr_checks import DOC, SOURCE, TARGET, GitSelectorFixture, modification


FULL = full_plan()
RUST = {"test", "clippy", "gfw_sim", "kani/core", "kani/crypto-buffers"}
ALL = RUST | {"wiki", "audit"}
REF = "refs/pull/42/merge"


class EquivalenceTests(unittest.TestCase):
    def test_limit_counts_previous_runs_of_this_pr_only(self):
        event = {"HEAD_SHA": "a" * 40, "MERGE_SHA": "b" * 40}
        other = {**run_record(10, event), "referenced_workflows": [{"ref": "refs/pull/9/merge", "sha": "c" * 40}]}
        pages = [{"workflow_runs": [run_record(11, event), *([other] * 99)]},
                 {"workflow_runs": [run_record(i, event) for i in range(9, 0, -1)]}]
        env = {"GITHUB_HEAD_REF": "feature", "GITHUB_REF": REF, "GITHUB_RUN_NUMBER": "11"}
        with patch.dict(os.environ, env), patch.object(reuse, "api", side_effect=pages) as api:
            self.assertEqual([run["id"] for _, run in reuse.recent_runs()], [9, 8, 7, 6, 5, 4])
            self.assertIn("page=2", api.call_args.args[0])

    def test_every_combination_requires_all_inputs_to_match(self):
        unaffected = {
            "README.md": ALL - {"wiki"},
            "ParallaX-DeepWiki/index.md": ALL - {"wiki"},
            "formal/COVERAGE.md": ALL,
            "tests/test_uninstall_stop.py": ALL,
            SOURCE: {"wiki", "audit"},
            "Cargo.lock": set(),
            ".github/workflows/ci-pr.yml": set(),
        }
        for size in range(len(unaffected) + 1):
            for paths in itertools.combinations(unaffected, size):
                expected = ALL.intersection(*(unaffected[path] for path in paths))
                self.assertEqual(reuse.equivalent_checks(map(modification, paths), FULL, FULL), expected, paths)
        for change in (replace(modification(DOC), status="A"), replace(modification(DOC), status="D"),
                       replace(modification(SOURCE), new_mode="120000"), modification("unknown.md")):
            self.assertFalse(reuse.equivalent_checks([change], FULL, FULL))

    def test_incompatible_test_modes_targets_and_ignored_tests(self):
        selected = plan([modification(TARGET), modification("tests/gfw_simulator.rs")])
        other = {**selected, "targets": '["privacy_validation"]'}
        self.assertEqual(reuse.equivalent_checks([], selected, selected), {"wiki", "test", "clippy", "gfw_sim"})
        self.assertEqual(reuse.equivalent_checks([], selected, other), {"wiki", "clippy", "gfw_sim"})
        for old, new in ((FULL, selected), (selected, FULL)):
            self.assertEqual(reuse.equivalent_checks([], old, new), {"wiki", "clippy"})


def run_record(number, event):
    return {"event": "pull_request", "id": number, "run_number": number, "run_attempt": 1,
            "created_at": datetime.now(timezone.utc).isoformat(), "path": ".github/workflows/ci-pr.yml",
            "head_sha": event["HEAD_SHA"], "conclusion": "cancelled",
            "referenced_workflows": [{"ref": REF, "sha": event["MERGE_SHA"]}]}


def job(run, name, *steps, result="success"):
    return {"name": name, "status": "completed", "conclusion": result, "run_id": run["id"],
            "head_sha": run["head_sha"], "run_attempt": 1,
            "steps": [{"name": step, "conclusion": "success"} for step in steps]}


class HistoryTests(GitSelectorFixture):
    def revision(self, path, text):
        self.write(path, text)
        event = self.merge()
        self.git("branch", f"pr-{event['MERGE_SHA']}")
        self.git("checkout", "-q", "topic")
        self.git("branch", "-f", "main", self.origin)
        return event

    def replay(self, event, runs, jobs, **overrides):
        checkout = self.directory / "checkout"
        if not checkout.exists():
            self.git("clone", "-q", "--depth", "2", "--branch", f"pr-{event['MERGE_SHA']}",
                     self.repo.as_uri(), str(checkout))
        with chdir(checkout):
            selection = plan(reuse.diff(event["BASE_SHA"], event["MERGE_SHA"]))
        env = {**self.env, **event, "GITHUB_HEAD_REF": "feature/docs", "GITHUB_RUN_NUMBER": "4",
               "GITHUB_REF": REF, "SELECTION": json.dumps(selection), **overrides}

        def api(path):
            if path.startswith("actions/workflows/ci-pr.yml/runs?"):
                self.assertIn("branch=feature%2Fdocs", path)
                return {"workflow_runs": runs}
            entries = jobs[int(path.split("/")[2])]
            return {"jobs": entries, "total_count": len(entries)}

        with chdir(checkout), patch.dict(os.environ, env, clear=True), patch.object(reuse, "api", api):
            return reuse.lookup()

    def test_cancelled_run_preserves_only_completed_steps_and_jobs(self):
        first = run_record(1, self.revision(SOURCE, "code"))
        current = self.revision(SOURCE, "more code")
        jobs = [job(first, reuse.LINT, reuse.WIKI, result="cancelled"),
                job(first, reuse.AUDIT, "Report audit debt introduced by this change"),
                job(first, "kani / kani (core)", reuse.PROOF)]
        self.assertEqual(self.replay(current, [first], {1: jobs}), {"wiki": 1, "audit": 1})
        self.assertEqual(self.replay(current, [first], {}, HEAD_SHA=self.origin), {})
        self.assertEqual(self.replay(current, [first], {}, SELECTION="{}"), {})

    def test_skips_do_not_refresh_hits_and_a_newer_failure_blocks_an_old_success(self):
        first = run_record(1, self.revision(SOURCE, "code"))
        second = run_record(2, self.revision(DOC, "first edit"))
        current = self.revision(DOC, "second edit")
        for outcome, kept in (
            (job(second, "kani / kani (crypto-buffers)", reuse.PROOF, result="failure"), {}),
            (job(second, "kani / kani (crypto-buffers)", result="cancelled"), {"kani/crypto-buffers": 1}),
            (job(second, "kani / kani (crypto-buffers)"), {}),
            ({**job(second, "kani / kani (crypto-buffers)", result="cancelled"),
              "steps": [{"name": reuse.PROOF, "conclusion": "failure"}]}, {}),
        ):
            jobs = {1: [job(first, f"kani / kani ({name})", reuse.PROOF) for name in reuse.KANI_SHARDS],
                    2: [job(second, "kani / kani (core)", result="skipped"), outcome,
                        job(second, "gfw-sim", "cargo test --test gfw_simulator")]}
            with self.subTest(conclusion=outcome["conclusion"], steps=outcome["steps"]):
                self.assertEqual(self.replay(current, [first, second], jobs),
                                 {"kani/core": 1, "gfw_sim": 2, **kept})

    def test_tree_identity_not_push_order_and_new_fixture_reads(self):
        first = run_record(1, self.revision(SOURCE, 'include_str!("../CONTRIBUTING.md");'))
        self.revision(SOURCE, "intervening code")
        self.git("checkout", "-q", "-B", "topic", first["head_sha"])
        current = self.revision(DOC, "new input")
        jobs = [job(first, "kani / kani (core)", reuse.PROOF),
                job(first, reuse.AUDIT, "Report audit debt introduced by this change")]
        self.assertEqual(self.replay(current, [first], {1: jobs}), {"audit": 1})

    def test_wrong_base_head_ref_age_event_and_run_number(self):
        first = run_record(1, self.revision(SOURCE, "code"))
        self.write(DOC, "updated")
        current = self.merge(changed_base=True)
        self.git("branch", f"pr-{current['MERGE_SHA']}")
        self.assertEqual(self.replay(current, [first], {}), {})
        for overrides in ({"head_sha": self.origin}, {"run_number": 4}, {"event": "push"},
                          {"created_at": "2000-01-01T00:00:00Z"}, {"referenced_workflows": []},
                          {"referenced_workflows": [{"ref": "refs/pull/43/merge", "sha": current["MERGE_SHA"]}]}):
            run = {**run_record(2, current), **overrides}
            with self.subTest(overrides=overrides):
                self.assertEqual(self.replay(current, [run], {}), {})

    def test_unavailable_or_incomplete_history_runs_original_plan(self):
        for error in (subprocess.TimeoutExpired("gh", 8), ValueError("truncated"), KeyError("sha")):
            with patch.dict(os.environ, {**self.env, "GITHUB_SERVER_URL": "https://github.com",
                                         "GITHUB_REPOSITORY": "example/project"}), patch.object(
                    reuse, "lookup", side_effect=error):
                self.output.write_text("")
                reuse.main()
                self.assertEqual(self.output.read_text(), "reused={}\nkani_shards=\n")
        with patch.object(reuse, "api", return_value={"jobs": [], "total_count": 101}):
            with self.assertRaises(ValueError):
                list(reuse.outcomes({"id": 123, "run_attempt": 1}, FULL))


if __name__ == "__main__":
    unittest.main()
