#!/usr/bin/env python3
"""Check PR CI selection against an independent coverage model and real Git diffs."""

from dataclasses import dataclass, replace
from itertools import product
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from select_pr_checks import Change, parse_raw_diff, plan, select_from_checkout


SELECTOR = Path(__file__).with_name("select_pr_checks.py").resolve()
DOC = "CONTRIBUTING.md"
PACKAGED_DOC = "README.md"
TARGET = "tests/protocol_e2e.rs"
OTHER_TARGET = "tests/privacy_validation.rs"
SIMULATOR = "tests/gfw_simulator.rs"
LAB = "ci/gfw-lab/src/scenario.rs"
MODELS = "verification/concurrency/tests/loom.rs"
CANARY = "verification/sanitizers/native.c"
SOURCE = "src/lib.rs"
UNICODE_SOURCE = "src/分析 tools.rs"
UNKNOWN = "Cargo.toml"
UNSAFE_PROSE = "ParallaX-DeepWiki/bad\nname.md"

BOOLEAN_LANES = (
    "clippy", "gfw_sim", "codeql", "semgrep", "dudect", "dudect_measure",
    "package_smoke", "sanitizers", "gfw_lab",
)
INTEGRATION_LANES = frozenset({"clippy", "codeql", "semgrep", "dudect", "sanitizers"})


@dataclass(frozen=True)
class Obligations:
    lanes: frozenset[str] = frozenset()
    target: str = ""
    assurance: int = 0


# These are policy examples, independent of the selector's path patterns.
OBLIGATIONS = {
    DOC: Obligations(),
    PACKAGED_DOC: Obligations(frozenset({"package_smoke"})),
    TARGET: Obligations(INTEGRATION_LANES, "protocol_e2e", 2),
    OTHER_TARGET: Obligations(INTEGRATION_LANES, "privacy_validation", 2),
    SIMULATOR: Obligations(INTEGRATION_LANES | {"gfw_sim"}, assurance=2),
    LAB: Obligations(frozenset({"gfw_lab", "gfw_sim", "codeql", "semgrep"}), "gfw_sim_provenance"),
    MODELS: Obligations(frozenset({"codeql", "semgrep"}), assurance=1),
    CANARY: Obligations(frozenset({"codeql", "semgrep", "sanitizers"})),
}
FULL = {
    **dict.fromkeys(BOOLEAN_LANES, "true"),
    "core": "full", "targets": "[]", "assurance": "full", "scope": "full",
    "semgrep_source_paths": "[]",
}


def source_plan(paths):
    return {
        **FULL,
        "semgrep_source_paths": json.dumps(sorted(paths), ensure_ascii=False, separators=(",", ":")),
    }


def expected(paths):
    if not paths or any(path != SOURCE and path not in OBLIGATIONS for path in paths):
        return FULL
    if SOURCE in paths:
        return source_plan([SOURCE])
    rows = [OBLIGATIONS[path] for path in paths]
    targets = sorted({row.target for row in rows if row.target})
    return {
        **{lane: "true" if any(lane in row.lanes for row in rows) else "false"
           for lane in BOOLEAN_LANES},
        "core": "targets" if targets else "none",
        "targets": json.dumps(targets, separators=(",", ":")),
        "assurance": ("none", "models", "full")[max(row.assurance for row in rows)],
        "scope": "scoped",
        "semgrep_source_paths": "[]",
    }


def modification(path):
    return Change("100644", "100644", "a" * 7, "b" * 7, "M", path)


class RawDiffTests(unittest.TestCase):
    def test_parse_raw_diff_preserves_every_record(self):
        self.assertEqual(parse_raw_diff(b""), [])
        header = b":100644 100644 aaaaaaa bbbbbbb M\x00"
        self.assertEqual(
            parse_raw_diff(header + b"CONTRIBUTING.md\x00" + header + b"docs/a b.md\x00"),
            [modification(DOC), modification("docs/a b.md")],
        )

    def test_reject_malformed_raw_diff(self):
        header = b":100644 100644 aaaaaaa bbbbbbb M\x00"
        records = (
            b"M\tREADME.md\n",
            header,
            header + b"README.md",
            header + b"\x00",
            header + b"README.\xff\x00",
            header + b"README.md\x00trailing\x00",
            b":10064x 100644 aaaaaaa bbbbbbb M\x00README.md\x00",
            b":100644 100644 not-hex bbbbbbb M\x00README.md\x00",
            b":100644 100644 aaaaaaa bbbbbbb R100\x00README.md\x00NEW.md\x00",
            b"::100644 100644 100644 aaaaaaa bbbbbbb ccccccc MM\x00README.md\x00",
        )
        for raw in records:
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                parse_raw_diff(raw)

    def test_malformed_diff_at_selection_boundary_runs_full_checks(self):
        event = {"EVENT_NAME": "pull_request", "BASE_SHA": "a" * 40,
                 "HEAD_SHA": "b" * 40, "MERGE_SHA": "c" * 40}
        parents = " ".join(event[name] for name in ("MERGE_SHA", "BASE_SHA", "HEAD_SHA")).encode()
        with patch.dict(os.environ, event), patch("select_pr_checks.git", side_effect=[parents, b"bad"]):
            selection, _ = select_from_checkout()
        self.assertEqual(selection, FULL)


class SelectionModelTests(unittest.TestCase):
    def assert_matches_model(self, selector, paths):
        self.assertEqual(selector(map(modification, paths)), expected(paths))

    def test_every_combination_matches_the_independent_coverage_model(self):
        # A finite diff reduces to the classes present. Union is associative,
        # commutative and idempotent, and an unknown class selects the full suite.
        examples = (*OBLIGATIONS, SOURCE, UNKNOWN)
        for mask in product((False, True), repeat=len(examples)):
            paths = [path for path, include in zip(examples, mask) if include]
            changes = [modification(path) for path in paths]
            with self.subTest(paths=paths):
                result = expected(paths)
                self.assert_matches_model(plan, paths)
                self.assertEqual(plan(reversed(changes)), result)
                self.assertEqual(plan([*changes, modification("AI_USAGE.md")]),
                                 result if changes else expected([DOC]))
                if changes:
                    for added in examples:
                        if added in paths:
                            continue
                        extended = plan([*changes, modification(added)])
                        self.assertEqual(extended, expected([*paths, added]))
                        for lane in BOOLEAN_LANES:
                            if result[lane] == "true":
                                self.assertEqual(extended[lane], "true", (added, lane))

    def test_more_files_in_same_class_do_not_change_needed_checks(self):
        equivalents = {
            DOC: ("CODE_OF_CONDUCT.md", "AI_USAGE.md", "DEPLOYMENT.md", "ParallaX-DeepWiki/prose.md",
                  "assets/logo/png/parallax-wordmark-dark-1024.png"),
            PACKAGED_DOC: ("LICENSE", "NOTICE"),
            LAB: ("ci/gfw-lab/src/bin/origin.rs",),
            MODELS: ("verification/concurrency/src/scenarios.rs",),
            CANARY: ("verification/sanitizers/src/bin/epoll_publication.rs",),
        }
        for representative, extra_paths in equivalents.items():
            for path in extra_paths:
                with self.subTest(path=path):
                    self.assertEqual(plan([modification(path)]), expected([representative]))
            with self.subTest(representative=representative):
                self.assertEqual(plan(map(modification, (representative, *extra_paths))),
                                 expected([representative]))

    def test_unknown_lookalikes_and_invalid_records_run_full_checks(self):
        paths = (
            "README.txt", "docs/README.md", "docs/guide.md", "src/test-data.bin", "Cargo.toml",
            ".github/workflows/ci-pr.yml", "ParallaX-DeepWiki/sub/prose.md",
            "ParallaX-DeepWiki/prose.md/child", "assets/logo/image.svg",
            "tests/unlisted.rs", "tests/support/protocol_e2e.rs",
            "ci/gfw-lab/Cargo.toml", "verification/concurrency/supply-chain/audits.toml",
            "verification/sanitizers/Cargo.lock", "/CONTRIBUTING.md", "./CONTRIBUTING.md",
            "ParallaX-DeepWiki/../CONTRIBUTING.md", "ParallaX-DeepWiki/bad\nname.md",
            "tests\\protocol_e2e.rs",
        )
        for path in paths:
            with self.subTest(path=path):
                self.assertEqual(plan([modification(path)]), FULL)
        doc = modification(DOC)
        for invalid in (
            replace(doc, status="A"), replace(doc, status="D"), replace(doc, status="T"),
            replace(doc, old_mode="100755"), replace(doc, new_mode="120000"),
            replace(doc, old_oid="0" * 7), replace(doc, new_oid=doc.old_oid),
            replace(doc, new_oid="abc-not-an-oid"),
        ):
            with self.subTest(invalid=invalid):
                self.assertEqual(plan([modification(LAB), invalid]), FULL)
        self.assertEqual(plan([doc, doc]), FULL)

    def test_semgrep_paths_include_the_verified_rust_sources_in_known_mixed_diffs(self):
        paths = [UNICODE_SOURCE, "src/transport/tcp.rs", SOURCE]
        for selected in ([SOURCE], [UNICODE_SOURCE], paths, list(reversed(paths))):
            with self.subTest(selected=selected):
                self.assertEqual(plan(map(modification, selected)), source_plan(selected))
                self.assertEqual(plan(map(modification, [*selected, *OBLIGATIONS])), source_plan(selected))

    def test_unknown_or_structural_records_do_not_export_partial_semgrep_paths(self):
        source = modification(SOURCE)
        for other in (
            modification(UNKNOWN), modification(".github/semgrep/example.yml"),
            modification("src/data.txt"), modification("src/bad\nname.rs"),
            replace(modification("src/added.rs"), status="A"),
            replace(modification("src/deleted.rs"), status="D"),
            replace(modification("src/linked.rs"), new_mode="120000"),
            replace(modification(DOC), new_mode="100755"),
            replace(modification(PACKAGED_DOC), status="A"),
            source,
        ):
            with self.subTest(other=other):
                self.assertEqual(plan([source, other]), FULL)
                self.assertEqual(plan([other, modification(DOC), source]), FULL)

    def test_semgrep_path_output_limit_counts_utf8_bytes(self):
        paths = [f"src/{index:02}-{'界' * 75}.rs" for index in range(17)]
        last_path = "src/boundary.rs"
        unpadded = source_plan([*paths, last_path])["semgrep_source_paths"]
        padding = "x" * (4096 - len(unpadded.encode("utf-8")))
        within_limit = [*paths, f"src/boundary{padding}.rs"]
        over_limit = [*paths, f"src/boundary{padding}x.rs"]
        accepted = source_plan(within_limit)
        self.assertEqual(len(accepted["semgrep_source_paths"].encode("utf-8")), 4096)
        self.assertLess(len(source_plan(over_limit)["semgrep_source_paths"]), 4096)
        self.assertEqual(plan(map(modification, within_limit)), accepted)
        self.assertEqual(plan(map(modification, over_limit)), FULL)
        self.assertEqual(plan(map(modification, [DOC, *within_limit])), accepted)
        self.assertEqual(plan(map(modification, [DOC, *over_limit])), FULL)

    def test_model_rejects_missing_necessity_first_match_and_intersection(self):
        paths = [DOC, LAB, MODELS, TARGET, SIMULATOR]
        self.assert_matches_model(plan, paths)

        def intersect_lanes(changes):
            changes = list(changes)
            individual = [plan([change]) for change in changes]
            return {
                **plan(changes),
                **{lane: str(all(result[lane] == "true" for result in individual)).lower()
                   for lane in BOOLEAN_LANES},
            }

        alternatives = {
            "missing lab necessity": lambda changes: {**plan(changes), "targets": '["protocol_e2e"]'},
            "missing integration necessity": lambda changes: {**plan(changes), "dudect": "false"},
            "first applicable class wins": lambda changes: plan([next(changes)]),
            "intersect selected checks": intersect_lanes,
            "lost full assurance": lambda changes: {**plan(changes), "assurance": "models"},
        }
        for name, selector in alternatives.items():
            with self.subTest(name=name), self.assertRaises(AssertionError):
                self.assert_matches_model(selector, paths)


class GitSelectorFixture(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.directory = Path(directory.name)
        self.repo = self.directory / "repo"
        self.repo.mkdir()
        self.output = self.directory / "outputs"
        self.summary = self.directory / "summary"
        self.env = {
            **{name: value for name, value in os.environ.items() if not name.startswith("GIT_")},
            "GIT_CONFIG_GLOBAL": os.devnull,
            "GIT_CONFIG_NOSYSTEM": "1",
            "GITHUB_OUTPUT": str(self.output),
            "GITHUB_STEP_SUMMARY": str(self.summary),
        }
        self.git("init", "-q", "--initial-branch=main", "--template=")
        self.git("config", "user.name", "PR selector fixture")
        self.git("config", "user.email", "pr-selector@example.invalid")
        self.git("config", "core.fileMode", "true")
        for path in (DOC, PACKAGED_DOC, TARGET, SIMULATOR, UNSAFE_PROSE, SOURCE, UNICODE_SOURCE):
            self.write(path, "original\n")
        self.origin = self.commit("initial")
        self.git("checkout", "-q", "-b", "topic")

    def git(self, *args):
        return subprocess.run(
            ["git", *args], cwd=self.repo, env=self.env,
            check=True, text=True, capture_output=True,
        ).stdout.strip()

    def write(self, name, content):
        path = self.repo / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")

    def commit(self, message):
        self.git("add", "--all")
        self.git("commit", "-q", "-m", message)
        return self.git("rev-parse", "HEAD")

    def merge(self, *, changed_base=False):
        head = self.commit("topic update")
        self.git("checkout", "-q", "main")
        base = self.origin
        if changed_base:
            # A base-only code change is present in the merge tree but absent
            # from the PR patch. Comparing to the merge base would include it.
            self.write("src/already_on_base.rs", "// base-only change\n")
            base = self.commit("base advances")
        self.git("merge", "-q", "--no-ff", "topic", "-m", "test merge")
        return {"BASE_SHA": base, "HEAD_SHA": head, "MERGE_SHA": self.git("rev-parse", "HEAD")}

    def select(self, event=None, *, cwd=None, **overrides):
        self.output.write_text("", encoding="utf-8")
        self.summary.write_text("", encoding="utf-8")
        result = subprocess.run(
            [sys.executable, str(SELECTOR)], cwd=cwd or self.repo, check=True,
            env={**self.env, "EVENT_NAME": "pull_request", **(event or {}), **overrides},
            text=True, capture_output=True,
        )
        entries = [line.split("=", 1) for line in self.output.read_text(encoding="utf-8").splitlines()]
        self.assertTrue(entries, result.stdout + result.stderr)
        self.assertEqual(len(entries), len(dict(entries)))
        return dict(entries)


class GitSelectorTests(GitSelectorFixture):
    def test_actual_merge_tree_is_compared_to_its_first_parent(self):
        self.write(DOC, "changed in topic\n")
        event = self.merge(changed_base=True)
        self.assertEqual(self.select(event), expected([DOC]))

    def test_packaged_prose_retains_package_smoke_in_scoped_plan(self):
        self.write(PACKAGED_DOC, "changed in topic\n")
        self.assertEqual(self.select(self.merge()), expected([PACKAGED_DOC]))

    def test_selects_changes_present_only_in_the_tested_merge_tree(self):
        self.write(DOC, "changed in topic\n")
        head = self.commit("topic update")
        self.git("checkout", "-q", "main")
        self.git("merge", "-q", "--no-ff", "--no-commit", "topic")
        self.write(SIMULATOR, "edit in merge result\n")
        event = {"BASE_SHA": self.origin, "HEAD_SHA": head, "MERGE_SHA": self.commit("test merge")}
        self.assertEqual(self.select(event), expected([DOC, SIMULATOR]))

    def test_github_output_keeps_exact_utf8_paths_and_summary_uses_count(self):
        self.write(UNICODE_SOURCE, "changed in topic\n")
        self.write(SOURCE, "also changed in topic\n")
        self.write(DOC, "changed prose\n")
        self.write(PACKAGED_DOC, "changed packaged prose\n")
        self.write(TARGET, "changed integration test\n")
        event = self.merge()
        self.git("config", "diff.relative", "true")
        self.assertEqual(self.select(event), source_plan([UNICODE_SOURCE, SOURCE]))
        self.assertEqual(self.select(event, cwd=self.repo / "tests"), source_plan([UNICODE_SOURCE, SOURCE]))
        summary = self.summary.read_text(encoding="utf-8")
        self.assertIn("| `semgrep_source_paths` | `2 selected` |", summary)
        self.assertNotIn(UNICODE_SOURCE, summary)

    def test_wrong_or_ambiguous_merge_identity_runs_full_checks(self):
        self.write(DOC, "changed in topic\n")
        event = self.merge(changed_base=True)
        for overrides in (
            {"BASE_SHA": self.origin},
            {"BASE_SHA": event["HEAD_SHA"], "HEAD_SHA": event["BASE_SHA"]},
            {"HEAD_SHA": self.origin},
            {"MERGE_SHA": event["HEAD_SHA"]},
            {"MERGE_SHA": event["MERGE_SHA"][:12]},
            {"BASE_SHA": ""},
            {"HEAD_SHA": "HEAD^2"},
        ):
            with self.subTest(overrides=overrides):
                self.assertEqual(self.select(event, **overrides), FULL)
        self.git("checkout", "-q", "--detach", event["HEAD_SHA"])
        self.assertEqual(self.select(event), FULL)
        self.assertEqual(self.select(event, MERGE_SHA=event["HEAD_SHA"]), FULL)

    def test_non_pull_request_events_run_full_checks(self):
        self.write(DOC, "changed in topic\n")
        event = self.merge()
        for event_name in ("", "push", "schedule", "workflow_dispatch", "pull_request_target"):
            with self.subTest(event_name=event_name):
                self.assertEqual(self.select(event, EVENT_NAME=event_name), FULL)

    def test_selects_later_lane_even_beyond_the_github_diff_file_limit(self):
        # Set up already-tracked prose so a clipped view could falsely choose
        # the docs plan. The later simulator path must still be observed.
        for idx in range(305):
            self.write(f"ParallaX-DeepWiki/doc-{idx:03}.md", "original\n")
        updated_origin = self.commit("large tracked folder")
        self.git("branch", "-f", "main", updated_origin)
        self.origin = updated_origin
        for idx in range(305):
            self.write(f"ParallaX-DeepWiki/doc-{idx:03}.md", "prose edit\n")
        self.write(SIMULATOR, "changed simulator test\n")
        self.assertEqual(self.select(self.merge()), expected([DOC, SIMULATOR]))

    def test_gitlink_changes_are_seen_despite_ignore_configuration(self):
        self.git("checkout", "-q", "main")
        self.git("config", "diff.ignoreSubmodules", "all")
        self.git("update-index", "--add", "--cacheinfo", f"160000,{self.origin},vendor/hidden")
        self.git("commit", "-q", "-m", "tracked gitlink")
        base = self.git("rev-parse", "HEAD")
        self.git("checkout", "-q", "-B", "topic", base)
        self.write(DOC, "changed in topic\n")
        self.git("add", DOC)
        self.git("update-index", "--cacheinfo", f"160000,{base},vendor/hidden")
        self.git("commit", "-q", "-m", "topic updates the gitlink and prose")
        head = self.git("rev-parse", "HEAD")
        self.git("checkout", "-q", "main")
        self.git("merge", "-q", "--no-ff", "topic", "-m", "test merge")
        merge = self.git("rev-parse", "HEAD")
        self.assertNotIn("vendor/hidden", self.git("diff", "--raw", base, merge, "--"))
        self.assertEqual(self.select({"BASE_SHA": base, "HEAD_SHA": head, "MERGE_SHA": merge}), FULL)

    def test_structural_and_unsafe_changes_run_full_checks(self):
        def symlink():
            (self.repo / DOC).unlink()
            (self.repo / DOC).symlink_to(TARGET)

        cases = {
            "deletion": lambda: (self.repo / DOC).unlink(),
            "rename": lambda: self.git("mv", DOC, "CODE_OF_CONDUCT.md"),
            "new file": lambda: self.write("ParallaX-DeepWiki/new.md", "new prose\n"),
            "symlink": symlink,
            "executable mode": lambda: (self.repo / DOC).chmod(0o755),
            "newline path": lambda: self.write(UNSAFE_PROSE, "modified unsafe name\n"),
        }
        for case, edit in cases.items():
            with self.subTest(case=case):
                self.git("checkout", "-q", "topic")
                self.git("reset", "-q", "--hard", self.origin)
                self.git("branch", "-f", "main", self.origin)
                edit()
                self.assertEqual(self.select(self.merge()), FULL)


if __name__ == "__main__":
    unittest.main()
