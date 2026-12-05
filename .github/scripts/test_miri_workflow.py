#!/usr/bin/env python3
"""Exercise the Miri workflow's per-module coverage gate with mocked cargo."""

import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import textwrap
import unittest

from run_miri import SLOW_GROUPS, partition


WORKFLOW = Path(__file__).parents[1] / "workflows" / "miri.yml"
RUNNER = Path(__file__).with_name("run_miri.py")
FILTERS = (
    "transport::udp::quic::varint::",
    "transport::udp::quic::frame::",
    "traffic::",
    "protocol::command::",
)


class MiriWorkflowTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.bin = self.root / "bin"
        self.bin.mkdir()
        self.log = self.root / "cargo.jsonl"
        self.env = {
            **os.environ,
            "PATH": f"{self.bin}{os.pathsep}{os.environ['PATH']}",
            "TOOL_LOG": str(self.log),
        }
        cargo = self.bin / "cargo"
        cargo.write_text(f"#!{sys.executable}\n" + textwrap.dedent('''\
            import json
            import os
            import sys

            args = sys.argv[1:]
            with open(os.environ["TOOL_LOG"], "a") as log:
                log.write(json.dumps(args) + "\\n")
            assert args[:6] == ["+nightly", "miri", "test", "--locked", "--lib", "--"]
            if args[7:] == ["--list"]:
                if os.environ.get("LIST_FAIL"):
                    sys.exit(42)
                names = json.loads(os.environ["MIRI_TEST_FIXTURES"])
                for name in names:
                    print(f"{name}: test")
                print(f"{len(names)} tests, 0 benchmarks")
            else:
                assert args[6] == "--exact" and args[7:]
                if os.environ.get("RUN_FAIL_TEST") in args[7:]:
                    sys.exit(43)
            '''))
        cargo.chmod(0o755)

    def run_workflow(self, test_filter, names, **env):
        self.log.write_text("")
        result = subprocess.run(
            [sys.executable, str(RUNNER), test_filter],
            cwd=self.root, env={**self.env, "MIRI_TEST_FIXTURES": json.dumps(names), **env},
            text=True, capture_output=True,
        )
        calls = [json.loads(line) for line in self.log.read_text().splitlines()]
        return result, calls

    def test_each_discovered_test_is_run_exactly_once(self):
        workflow = WORKFLOW.read_text()
        matrix_filters = re.findall(r"^            filter: '([^']+)'$", workflow, re.M)
        self.assertEqual(tuple(matrix_filters), FILTERS)
        self.assertEqual(tuple(SLOW_GROUPS), FILTERS)
        self.assertIn("          MIRI_TEST_FILTER: ${{ matrix.filter }}", workflow)
        self.assertIn('run: python3 .github/scripts/run_miri.py "$MIRI_TEST_FILTER"', workflow)
        for test_filter in FILTERS:
            with self.subTest(test_filter=test_filter):
                others = ["tests::example", "tests::new_case"]
                groups = [[test_filter + name for name in group]
                          for group in (*SLOW_GROUPS[test_filter], others)]
                names = [name for group in groups for name in group]
                result, calls = self.run_workflow(test_filter, names)
                self.assertEqual(result.returncode, 0, result.stderr)
                command = ["+nightly", "miri", "test", "--locked", "--lib", "--"]
                self.assertEqual(calls[0], command + [test_filter, "--list"])
                self.assertCountEqual(calls[1:], [command + ["--exact", *group] for group in groups])

    def test_any_empty_filter_fails_before_running_that_module(self):
        for test_filter in FILTERS:
            with self.subTest(test_filter=test_filter):
                result, calls = self.run_workflow(test_filter, [])
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(f"::error::Miri filter matched no tests: {test_filter}",
                              result.stderr)
                self.assertEqual(len(calls), 1)
                self.assertEqual(calls[0][-2:], [test_filter, "--list"])

    def test_missing_or_duplicate_tests_fail_before_running(self):
        test_filter = FILTERS[1]
        name = f"{test_filter}tests::example"
        for names in ([name], [name, name]):
            with self.subTest(names=names):
                result, calls = self.run_workflow(test_filter, names)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(len(calls), 1)

    def test_inventory_totals_cannot_hide_unparsed_tests(self):
        test_filter = FILTERS[0]
        for totals in ("2 tests, 0 benchmarks", "1 test, 1 benchmark"):
            with self.subTest(totals=totals):
                listing = f"{test_filter}tests::example: test\n\n{totals}\n"
                with self.assertRaisesRegex(ValueError, "invalid Miri test inventory"):
                    partition(test_filter, listing)

    def test_list_failures_propagate(self):
        for test_filter in FILTERS:
            with self.subTest(test_filter=test_filter):
                result, calls = self.run_workflow(test_filter, [], LIST_FAIL="1")
                self.assertEqual(result.returncode, 42)
                self.assertEqual(len(calls), 1)

    def test_miri_failures_propagate(self):
        name = f"{FILTERS[0]}tests::example"
        result, calls = self.run_workflow(FILTERS[0], [name], RUN_FAIL_TEST=name)
        self.assertEqual(result.returncode, 43)
        self.assertEqual(len(calls), 2)

    def test_path_triggers_cover_current_modules(self):
        workflow = WORKFLOW.read_text()
        self.assertNotIn("reorder", workflow)
        for path in (
            "src/transport/udp/quic/varint.rs",
            "src/transport/udp/quic/frame.rs",
            "src/traffic.rs",
            "src/protocol/command.rs",
            ".github/scripts/run_miri.py",
        ):
            self.assertTrue((WORKFLOW.parents[2] / path).is_file(), path)
            self.assertEqual(workflow.count(f"      - '{path}'"), 2, path)


if __name__ == "__main__":
    unittest.main()
