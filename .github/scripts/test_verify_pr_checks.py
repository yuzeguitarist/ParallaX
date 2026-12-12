"""Exercise the CI summary's selected and skipped job checks."""

import copy
import itertools
import json
import unittest

import run_kani_shard
from verify_pr_checks import FULL, KANI_SHARDS, SUITES, required_jobs, verify


def results(passing, **selection):
    checks = {name: {"result": "success" if name in passing else "skipped", "outputs": {}}
              for name in SUITES["all"]}
    checks["select"] = {"result": "success", "outputs": {**FULL, **selection}}
    return checks


class VerifyChecksTests(unittest.TestCase):
    def test_every_combination_of_reused_jobs_and_proof_shards(self):
        run_kani_shard.check_workflow_matrix()
        self.assertCountEqual(KANI_SHARDS, run_kani_shard.SHARDS)
        keys = ["test", "gfw_sim", *(f"kani/{name}" for name in KANI_SHARDS)]
        for mask in itertools.product((False, True), repeat=len(keys)):
            reused = {key: 123 for key, hit in zip(keys, mask) if hit}
            pending = [name for name in KANI_SHARDS if f"kani/{name}" not in reused]
            matrix = "" if pending == list(KANI_SHARDS) else json.dumps(pending, separators=(",", ":"))
            passing = required_jobs("pull_request", "main", "", FULL)
            for key, job in (("test", "test"), ("gfw_sim", "gfw-sim")):
                if key in reused:
                    passing.remove(job)
            if not pending:
                passing.remove("kani")
            with self.subTest(reused=reused):
                checks = results(passing, reused=json.dumps(reused), kani_shards=matrix)
                self.assertEqual(verify(checks, "pull_request", "main", ""), passing)
                checks["kani"]["result"] = "skipped" if pending else "success"
                with self.assertRaisesRegex(ValueError, "kani expected"):
                    verify(checks, "pull_request", "main", "")

    def test_reuse_cannot_exempt_unrelated_checks_or_unverified_shards(self):
        passing = required_jobs("pull_request", "main", "", FULL)
        for reuse, shards in (({"kani/core": 123}, "[]"), ({}, '["core"]'), ({"test": True}, ""),
                              ({"wiki": -1}, ""), ({"codeql": 123}, ""), ({"kani/typo": 123}, "")):
            with self.subTest(reuse=reuse), self.assertRaisesRegex(ValueError, "Invalid CI reuse"):
                verify(results(passing, reused=json.dumps(reuse), kani_shards=shards), "pull_request", "main", "")
        for event, base, suite in (("push", "", ""), ("workflow_dispatch", "", "all"),
                                   ("pull_request", "feature", "")):
            with self.assertRaisesRegex(ValueError, "Invalid CI reuse"):
                verify(results(passing, reused='{"wiki":123}'), event, base, suite)
        for job in ("lint", "dependency-assurance"):
            with self.assertRaisesRegex(ValueError, "expected success"):
                verify(results(passing - {job}, reused='{"wiki":123,"clippy":123,"audit":456}'),
                       "pull_request", "main", "")

    def test_requires_full_pull_request_checks_for_main_and_master(self):
        main = {"lint", "test", "gfw-sim", "gfw-lab", "codeql", "dependency-assurance", "kani", "dudect",
                "semgrep", "security-assurance", "security-sanitizers"}
        for branch, passing in (("main", main), ("master", main - {"codeql"}),
                                ("feature", {"dependency-assurance", "gfw-lab"})):
            with self.subTest(branch=branch):
                self.assertEqual(verify(results(passing), "pull_request", branch, ""), passing)
                if "kani" in passing:
                    for failure in ("failure", "cancelled", "skipped"):
                        with self.subTest(kani_result=failure):
                            checks = results(passing, semgrep_source_paths='["src/lib.rs"]')
                            checks["kani"]["result"] = failure
                            with self.assertRaisesRegex(ValueError, "kani expected success"):
                                verify(checks, "pull_request", branch, "")

    def test_scoped_pr_requires_affected_checks_and_expected_skips(self):
        passing = {"lint", "test", "dependency-assurance", "dudect", "security-assurance"}
        checks = results(passing, scope="scoped", core="targets", targets='["protocol_carrier"]',
                         gfw_sim="false", gfw_lab="false", codeql="false", semgrep="false", dudect_measure="false",
                         package_smoke="false", assurance="models", sanitizers="false")
        self.assertEqual(verify(checks, "pull_request", "main", ""), passing)
        unexpected_kani = copy.deepcopy(checks)
        unexpected_kani["kani"]["result"] = "success"
        with self.assertRaisesRegex(ValueError, "kani expected skipped"):
            verify(unexpected_kani, "pull_request", "main", "")
        checks["test"]["result"] = "skipped"
        with self.assertRaisesRegex(ValueError, "test expected success"):
            verify(checks, "pull_request", "main", "")

    def test_scoped_pr_requires_lab_on_nondefault_base_if_selected(self):
        passing = {"dependency-assurance", "gfw-lab"}
        checks = results(passing, scope="scoped", gfw_lab="true")
        self.assertEqual(verify(checks, "pull_request", "feature", ""), passing)
        checks["gfw-lab"]["result"] = "skipped"
        with self.assertRaisesRegex(ValueError, "gfw-lab expected success"):
            verify(checks, "pull_request", "feature", "")

    def test_push_and_manual_suites(self):
        core = {"lint", "test", "gfw-sim"}
        self.assertEqual(verify(results(core), "push", "", ""), core)
        for suite, jobs in SUITES.items():
            with self.subTest(suite=suite):
                self.assertEqual(verify(results(jobs), "workflow_dispatch", "", suite), jobs)
        with self.assertRaisesRegex(ValueError, "Unexpected CI event"):
            verify(results(core), "workflow_dispatch", "", "unknown")

    def test_rejects_bad_job_results_and_missing_dependencies(self):
        passing = {"lint", "test", "gfw-sim"}
        baseline = results(passing)
        for job, result in (("select", "skipped"), ("test", "failure"), ("test", "cancelled"),
                            ("formal", "failure"), ("formal", "success")):
            with self.subTest(job=job, result=result), self.assertRaises(ValueError):
                checks = copy.deepcopy(baseline)
                checks[job]["result"] = result
                verify(checks, "push", "", "")
        del baseline["test"]
        with self.assertRaisesRegex(ValueError, "Missing or unexpected CI job results"):
            verify(baseline, "push", "", "")

    def test_rejects_incomplete_or_inconsistent_selection(self):
        passing = {"lint", "test", "gfw-sim"}
        baseline = results(passing)
        del baseline["select"]["outputs"]["clippy"]
        with self.assertRaisesRegex(ValueError, "Missing or unexpected CI selection outputs"):
            verify(baseline, "push", "", "")
        for selection in ({"core": "all"}, {"clippy": True}, {"scope": "scoped"},
                          {"semgrep": "false"}, {"targets": '["unexpected"]'}):
            with self.subTest(selection=selection), self.assertRaises(ValueError):
                verify(results(passing, **selection), "push", "", "")

    def test_rejects_unsafe_or_noncanonical_cargo_targets(self):
        for targets in ('["--all-targets"]', '["b","a"]', '["a","a"]', '["a", "b"]', '[]'):
            with self.subTest(targets=targets), self.assertRaisesRegex(ValueError, "Invalid CI target"):
                verify(results(set(), scope="scoped", core="targets", targets=targets),
                       "pull_request", "main", "")


if __name__ == "__main__":
    unittest.main()
