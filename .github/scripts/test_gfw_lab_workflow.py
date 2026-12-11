"""Exercise the Linux GFW lab's profile selection and exit policy."""

import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
from textwrap import dedent
import unittest


WORKFLOW = Path(__file__).resolve().parents[1] / "workflows/e2e-gfw-lab.yml"
RUN_LAB = Path(__file__).resolve().parents[2] / "ci/gfw-lab/run-lab.sh"
EXPECTED = {
    "tcp": ("perfect broadband mobile_4g", "mobile_3g transpacific"),
    "quic": ("perfect mobile_4g", "lossy"),
}


class GFWLabWorkflowTests(unittest.TestCase):
    def setUp(self):
        linux = WORKFLOW.read_text(encoding="utf-8").split("\n  linux-e2e:\n", 1)[1]
        mark = "      - name: Run the GFW lab (${{ matrix.transport }})\n"
        step = linux.split(mark, 1)[1]
        self.inputs, body = step.split("        run: |\n", 1)
        self.script = dedent(re.split(r"\n(?= {0,9}\S)", body, maxsplit=1)[0])

        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        lab = self.root / "ci/gfw-lab/run-lab.sh"
        lab.parent.mkdir(parents=True)
        lab.write_text('#!/bin/bash\nprintf "%s\\n" "$PROFILES"\nexit "$LAB_EXIT"\n', encoding="utf-8")

        axis = re.search(r"^        transport: \[([^\]]+)\]$", linux, flags=re.MULTILINE)
        self.assertIsNotNone(axis)
        self.assertCountEqual(axis[1].split(", "), EXPECTED)
        groups = re.search(r"^        profile_group: \$\{\{ fromJSON\(github\.event_name == 'pull_request'"
                           r" && '([^']+)' \|\| '([^']+)'\) \}\}$", linux, flags=re.MULTILINE)
        self.assertIsNotNone(groups)
        self.pr_groups = json.loads(groups[1])
        self.full_groups = json.loads(groups[2])

    def run_lab_step(self, transport, group, outcome=0):
        env_file = self.root / "github-env"
        env_file.write_text("", encoding="utf-8")
        env = {**os.environ, "PROFILE_GROUP": group, "GITHUB_ENV": str(env_file), "LAB_EXIT": str(outcome)}
        for key in ("FAST_LINKS", "SLOW_LINKS"):
            condition = re.search(rf"^          {key}: \$\{{\{{ matrix\.transport == 'quic'"
                                  r" && '([^']+)' \|\| '([^']+)' \}\}$", self.inputs, flags=re.MULTILINE)
            self.assertIsNotNone(condition)
            env[key] = condition[1 if transport == "quic" else 2]
        result = subprocess.run(
            ["bash", "--noprofile", "--norc", "-eo", "pipefail", "-c", self.script],
            cwd=self.root, env=env, text=True, capture_output=True, timeout=15,
        )
        return result, env_file.read_text(encoding="utf-8")

    def test_pr_shards_cover_each_original_profile_once_in_full_order(self):
        self.assertEqual(self.pr_groups, ["fast-links", "slow-links"])
        self.assertEqual(self.full_groups, ["full"])
        for transport, expected in EXPECTED.items():
            with self.subTest(transport=transport):
                profiles = {}
                for group in self.pr_groups + self.full_groups:
                    result, _ = self.run_lab_step(transport, group)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    profiles[group] = result.stdout.strip()
                self.assertEqual(tuple(profiles[group] for group in self.pr_groups), expected)
                combined = " ".join(profiles[group] for group in self.pr_groups)
                self.assertEqual(profiles["full"], combined)
                self.assertEqual(len(combined.split()), len(set(combined.split())))

    def test_unknown_profile_and_lab_errors_fail_except_for_unreachable_origin(self):
        result, environment = self.run_lab_step("tcp", "unknown")
        self.assertEqual(result.returncode, 2)
        self.assertEqual(result.stdout.strip(), "::error::Unknown GFW lab profile group: unknown")
        self.assertEqual(environment, "")
        for code in (1, 2, 3):
            with self.subTest(code=code):
                result, environment = self.run_lab_step("tcp", "fast-links", outcome=code)
                self.assertEqual(result.returncode, 0 if code == 3 else code, result.stderr)
                self.assertEqual(environment, "LAB_SKIPPED=1\n" if code == 3 else "")

    def test_quic_relay_evidence_policies(self):
        script = RUN_LAB.read_text(encoding="utf-8")
        match = re.search(
            r"^(record_quic_relay_evidence\(\) \{.*?\n^\})",
            script,
            flags=re.MULTILINE | re.DOTALL,
        )
        self.assertIsNotNone(match)
        fn_body = match[1]

        cases = [
            # (policy, quic_count, tcp_count, expected_ok)
            ("quic-only", 1, 0, True),
            ("quic-only", 1, 1, False),
            ("quic-only", 0, 1, False),
            ("quic-only", 0, 0, False),
            ("allow-fallback", 1, 0, True),
            ("allow-fallback", 1, 2, True),
            ("allow-fallback", 0, 1, False),
            ("allow-fallback", 0, 0, False),
            ("observe-fallback", 1, 0, True),
            ("observe-fallback", 0, 1, True),
            ("observe-fallback", 2, 1, True),
            ("observe-fallback", 0, 0, False),
        ]
        for policy, quic_n, tcp_n, expected_ok in cases:
            with self.subTest(policy=policy, quic=quic_n, tcp=tcp_n):
                log_file = self.root / f"server-{policy}-{quic_n}-{tcp_n}.log"
                report_file = self.root / f"scenario-{policy}-{quic_n}-{tcp_n}.json"
                log_lines = (
                    ["ParallaX mux-over-QUIC data mode started\n"] * quic_n
                    + ["ParallaX mux data mode started\n"] * tcp_n
                )
                log_file.write_text("".join(log_lines), encoding="utf-8")
                report_file.write_text(
                    json.dumps({"scenario": "download", "ok": True, "detail": "ok"}) + "\n",
                    encoding="utf-8",
                )
                result = subprocess.run(
                    [
                        "bash",
                        "--noprofile",
                        "--norc",
                        "-uo",
                        "pipefail",
                        "-c",
                        f'{fn_body}\nrecord_quic_relay_evidence "$1" 0 "$2" "$3"',
                        "_",
                        str(log_file),
                        str(report_file),
                        policy,
                    ],
                    text=True,
                    capture_output=True,
                    timeout=15,
                )
                self.assertEqual(result.returncode == 0, expected_ok, result.stderr)
                report = json.loads(report_file.read_text(encoding="utf-8"))
                self.assertEqual(report["ok"], expected_ok)
                self.assertIn(f"({policy}): QUIC={quic_n}, TCP={tcp_n}", report["detail"])


if __name__ == "__main__":
    unittest.main()
