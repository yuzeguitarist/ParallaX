#!/usr/bin/env python3
"""Tests for the fuzz-target selector (select_targets.py).

Guards the property that motivated `nightly_select`: with a stale VPS pin the
since-pin diff selects the whole map, and the selector must still fuzz EVERY
target within a bounded window (no starvation) while running every core target
each night. Stdlib only.

Run: python3 fuzz/ci/test_select_targets.py
Wired into CI by fuzz-pr.yml's `select` job, next to `--check`.
"""
import importlib.util
import json
import subprocess
import sys
import unittest
from pathlib import Path

_HERE = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location("select_targets", _HERE / "select_targets.py")
sel = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(sel)

DATA = sel.load_map(_HERE / "target-map.toml")
CORE = DATA["selection"]["core"]
ALL_TARGETS = list(DATA["targets"].keys())
CAP = 10  # matches fuzz-nightly.yml's default cap


class NightlySelectTest(unittest.TestCase):
    def test_saturated_diff_sweeps_every_target(self):
        """Stale pin == whole map selected. cap=10 must still reach every target
        within a bounded window (the old bug left 19/25 never fuzzed at HEAD)."""
        chosen = set(ALL_TARGETS)
        seen: set[str] = set()
        rotating_slots = CAP - len(CORE)
        self.assertGreater(rotating_slots, 0, "core must leave room for rotating targets")
        rotation_nights = -(-(len(ALL_TARGETS) - len(CORE)) // rotating_slots)
        for day in range(rotation_nights):
            pick = sel.nightly_select(chosen, False, DATA, CAP, today_ord=day)
            self.assertEqual(len(pick), CAP, f"day {day}: expected {CAP} targets, got {pick}")
            self.assertEqual(len(set(pick)), CAP, f"day {day}: duplicate targets {pick}")
            for c in CORE:
                self.assertIn(c, pick, f"day {day}: core '{c}' must run every night")
            seen.update(pick)
        missing = set(ALL_TARGETS) - seen
        self.assertEqual(seen, set(ALL_TARGETS), f"targets never fuzzed in the window: {missing}")

    def test_pr_precise_harness_outranks_core_fill(self):
        files = ["fuzz/Cargo.toml", "fuzz/fuzz_targets/source_limit_admission.rs"]
        chosen, core_flag = sel.select_for_files(files, DATA)
        self.assertIn("source_limit_admission", chosen)
        self.assertTrue(core_flag)
        pick = sel.order_and_cap(chosen, core_flag, DATA, 4)
        self.assertEqual(pick[0], "source_limit_admission")
        self.assertEqual(len(pick), 4)

    def test_pr_core_only_fallback_order_is_unchanged(self):
        chosen, core_flag = sel.select_for_files(["fuzz/Cargo.toml"], DATA)
        self.assertEqual(chosen, set())
        self.assertTrue(core_flag)
        pick = sel.order_and_cap(chosen, core_flag, DATA, 4)
        self.assertEqual(pick, CORE[:4])

    def test_deterministic_per_day(self):
        chosen = set(ALL_TARGETS)
        a = sel.nightly_select(chosen, False, DATA, CAP, today_ord=42)
        b = sel.nightly_select(chosen, False, DATA, CAP, today_ord=42)
        self.assertEqual(a, b)

    def test_precise_small_diff_is_kept_and_filled(self):
        """A precise single-target diff still runs that target, padded up to cap."""
        pick = sel.nightly_select({"http2_frame_header"}, False, DATA, CAP, today_ord=7)
        self.assertIn("http2_frame_header", pick)
        self.assertEqual(len(pick), CAP)
        self.assertEqual(len(set(pick)), CAP)

    def test_never_exceeds_available_targets(self):
        pick = sel.nightly_select(set(ALL_TARGETS), False, DATA, CAP, today_ord=0)
        self.assertLessEqual(len(pick), len(ALL_TARGETS))
        self.assertTrue(set(pick) <= set(ALL_TARGETS))


class AllModeTest(unittest.TestCase):
    def run_selector(self, *args):
        return subprocess.run(
            [sys.executable, str(_HERE / "select_targets.py"), "--mode", "all", *args],
            input="", text=True, capture_output=True,
        )

    def test_all_mode_emits_every_target(self):
        result = self.run_selector()
        self.assertEqual(result.returncode, 0, result.stderr)
        targets, empty = result.stdout.splitlines()
        self.assertTrue(targets.startswith("targets="))
        self.assertEqual(json.loads(targets.removeprefix("targets=")), sorted(ALL_TARGETS))
        self.assertEqual(empty, "empty=false")

    def test_all_mode_rejects_diff_and_cap_options_without_emitting_a_matrix(self):
        diagnostic = "--mode all does not accept diff or cap options"
        cases = (
            ("--base", "deadbeef", diagnostic), ("--base", "", diagnostic),
            ("--pin", "deadbeef", diagnostic), ("--pin", "", diagnostic),
            ("--cap", "4", diagnostic), ("--cap", "0", diagnostic),
            ("--cap", "", "argument --cap:"),
            ("--files-from", "-", diagnostic), ("--files-from", "", diagnostic),
        )
        for option, value, message in cases:
            with self.subTest(option=option, value=value):
                result = self.run_selector(option, value)
                self.assertEqual(result.returncode, 2, result.stderr)
                self.assertEqual(result.stdout, "")
                self.assertIn(message, result.stderr)


if __name__ == "__main__":
    unittest.main(verbosity=2)
