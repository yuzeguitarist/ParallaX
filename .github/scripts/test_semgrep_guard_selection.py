"""Verify the Semgrep guard selection against its production scan inputs."""

import ast
import itertools
import json
import os
from pathlib import Path
import subprocess
import tempfile
from textwrap import dedent
import unittest
from unittest.mock import patch

import run_semgrep_guards as runner


SCRIPTS = Path(__file__).resolve().parent
GUARDS = tuple(name for shard in runner.SHARDS.values() for name in shard)
WHOLE_SRC = "check_crypto_rules.py"


def rust_literals(name):
    tree = ast.parse((SCRIPTS / name).read_text(encoding="utf-8"))
    literals = {node.value for node in ast.walk(tree)
                if isinstance(node, ast.Constant) and isinstance(node.value, str)}
    return {path for path in literals if path.startswith("src/") and path.endswith(".rs")}, literals


class SemgrepGuardSelectionTests(unittest.TestCase):
    def test_inventory_matches_source_reads_and_scans(self):
        self.assertEqual(len(GUARDS), len(runner.RUST_INPUTS))
        self.assertEqual(set(GUARDS), runner.RUST_INPUTS.keys())
        self.assertEqual({name for name, paths in runner.RUST_INPUTS.items() if paths is None},
                         {WHOLE_SRC})
        for name in GUARDS:
            with self.subTest(guard=name):
                paths, literals = rust_literals(name)
                if name == WHOLE_SRC:
                    self.assertIn("src", literals)
                else:
                    self.assertNotIn("src", literals)
                    self.assertEqual(runner.RUST_INPUTS[name], paths)
                    self.assertTrue(all((SCRIPTS.parents[1] / path).is_file() for path in paths))

    def test_every_combination_of_guard_paths_selects_exact_union(self):
        per_path = {"src/cli.rs": {WHOLE_SRC}}
        for name in GUARDS:
            if name != WHOLE_SRC:
                for path in rust_literals(name)[0]:
                    per_path.setdefault(path, {WHOLE_SRC}).add(name)
        for count in range(1, len(per_path) + 1):
            for paths in itertools.combinations(sorted(per_path), count):
                expected = set().union(*(per_path[path] for path in paths))
                selected = runner.select_guards(json.dumps(paths), "pull_request")
                self.assertEqual(selected, tuple(name for name in GUARDS if name in expected), paths)

    def test_unknown_or_malformed_selection_uses_all_guards(self):
        for raw in (None, "", "[]", "{}", "[", '["Cargo.toml"]', '[1]',
                    '["src/../file.rs"]', '["src//file.rs"]', '["src/path/file\n.rs"]',
                    '["src/cli.rs", "src/cli.rs"]', '["src/cli.rs", "tests/example.rs"]'):
            with self.subTest(raw=raw):
                self.assertEqual(runner.select_guards(raw, "pull_request"), GUARDS)
        with patch.dict(runner.RUST_INPUTS, {"unknown.py": {"src/lib.rs"}}):
            self.assertEqual(runner.select_guards('["src/lib.rs"]', "pull_request"), GUARDS)

    def test_native_events_keep_full_guards(self):
        for event in (None, "push", "schedule", "workflow_dispatch", "pull_request_target"):
            with self.subTest(event=event):
                self.assertEqual(runner.select_guards('["src/cli.rs"]', event), GUARDS)

    def test_only_empty_shards_report_success_without_installing_semgrep(self):
        workflow = (SCRIPTS.parent / "workflows/semgrep.yml").read_text(encoding="utf-8")
        step = workflow.split("        id: guards\n", 1)[1].split("\n  semgrep:", 1)[0]
        script = dedent(step.split("        run: |\n", 1)[1])
        self.assertIn("python3 -m venv /tmp/sg", script)
        # Stop exactly at the install boundary; a failure must never publish success.
        script = script.replace("python3 -m venv /tmp/sg", "exit 42")
        for shard, paths, event, empty in (
            ("key-phase", '["src/cli.rs"]', "pull_request", True),
            ("ack-mux", '["src/cli.rs"]', "pull_request", True),
            ("packets-buffers", '["src/cli.rs"]', "pull_request", False),
            ("key-phase", '["src/tls/quic/suite.rs"]', "pull_request", False),
            ("ack-mux", "malformed", "pull_request", False),
            ("key-phase", '["src/cli.rs"]', "push", False),
        ):
            with self.subTest(shard=shard, paths=paths, event=event), tempfile.TemporaryDirectory() as temp:
                output = Path(temp) / "output"
                output.touch()
                env = {**os.environ, "GITHUB_EVENT_NAME": event, "GUARD_SHARD": shard,
                       "SEMGREP_SOURCE_PATHS": paths, "GITHUB_OUTPUT": str(output)}
                run = subprocess.run(["bash", "-eo", "pipefail", "-c", script], cwd=SCRIPTS.parents[1],
                                     env=env, text=True, capture_output=True, timeout=10)
                self.assertEqual(run.returncode, 0 if empty else 42, run.stderr)
                self.assertEqual(output.read_text(), f"{shard}=success\n" if empty else "")


if __name__ == "__main__":
    unittest.main()
