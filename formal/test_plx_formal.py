#!/usr/bin/env python3
"""The formal checker finds a planted illegal transition, and the real model is clean."""

import os
import tempfile
import unittest
from unittest.mock import MagicMock, patch
from dataclasses import replace
from pathlib import Path

import plx_formal


class FormalModelTests(unittest.TestCase):
    def test_tlc_never_executes_an_implicit_temporary_jar(self):
        with patch.object(plx_formal.subprocess, "Popen") as java:
            for command in ("tlc", "all"):
                with self.subTest(command=command), self.assertRaises(SystemExit) as error:
                    plx_formal.main([command])
                self.assertEqual(error.exception.code, 2)
            java.assert_not_called()

    def test_tlc_resolves_relative_jar_against_invoking_cwd_not_repo_root(self):
        # F-003 regression: a relative --jar validated in the caller's CWD must
        # be resolved to its absolute path before Java runs with cwd=ROOT so an
        # archive at ROOT/<relative> cannot substitute for the caller's jar.
        with tempfile.TemporaryDirectory() as caller_dir, tempfile.TemporaryDirectory() as fake_root:
            caller = Path(caller_dir)
            root = Path(fake_root)
            trusted_jar = caller / "tla2tools.jar"
            trusted_jar.write_bytes(b"trusted")
            decoy_jar = root / "tla2tools.jar"
            decoy_jar.write_bytes(b"decoy")
            formal_dir = root / "formal"
            formal_dir.mkdir()
            for machine in plx_formal.machines():
                (formal_dir / f"{machine.name}.tla").write_text("---- MODULE X ----\n====\n")
                (formal_dir / f"{machine.name}.cfg").write_text("")

            seen_cmds = []

            def fake_popen(cmd, **kwargs):
                seen_cmds.append((cmd, kwargs.get("cwd")))
                proc = MagicMock()
                proc.communicate.return_value = ("Model checking completed. No error has been found.\n", "")
                proc.returncode = 0
                return proc

            original_cwd = Path.cwd()
            try:
                os.chdir(caller)
                with patch.object(plx_formal, "ROOT", root), \
                     patch.object(plx_formal, "FORMAL", formal_dir), \
                     patch.object(plx_formal.subprocess, "Popen", side_effect=fake_popen):
                    self.assertEqual(plx_formal.main(["tlc", "--jar", "tla2tools.jar"]), 0)
            finally:
                os.chdir(original_cwd)

            self.assertTrue(seen_cmds)
            for cmd, cwd in seen_cmds:
                jar_arg = cmd[cmd.index("-jar") + 1]
                self.assertTrue(Path(jar_arg).is_absolute(), jar_arg)
                self.assertEqual(Path(jar_arg), trusted_jar.resolve())
                self.assertNotEqual(Path(jar_arg), decoy_jar.resolve())
                self.assertEqual(cwd, root)

    def test_real_model_holds_and_matches_tla(self):
        reports = plx_formal.check_all()
        names = {report.name: report.states for report in reports}
        self.assertEqual(
            names,
            {
                "ParallaXSession": 108,
                "ParallaXReplay": 26,
                "ParallaXInbound": 32,
                "ParallaXRecords": 176,
                "ParallaXFragments": 23,
                "ParallaXMux": 17762,
                "ParallaXIdentityChunks": 5464,
                "ParallaXSources": 96022,
            },
        )
        for machine in plx_formal.machines():
            got = {item.name: item.formula for item in machine.invariants}
            self.assertEqual(got, EXPECTED_INVARIANTS[machine.name])

    def test_stale_insert_classified_as_replay_is_rejected(self):
        machine = plx_formal.replay_machine()
        bug = plx_formal.act(
            "StaleLooksLikeReplay",
            'prot = "on" /\\ n < 2',
            kind='"stale"',
            last='"replayed"',
            stored="FALSE",
            n="n + 1",
        )
        broken = replace(machine, actions=machine.actions + (bug,))
        with self.assertRaises(plx_formal.FormalError) as caught:
            plx_formal.check_machine(broken)
        message = str(caught.exception)
        self.assertIn("StaleIsNotAReplay", message)
        self.assertIn("StaleLooksLikeReplay", message)

    def test_app_data_before_identity_is_rejected(self):
        machine = plx_formal.session_machine()
        bug = plx_formal.act(
            "AppBeforeIdentity",
            'phase = "epoch0"',
            phase='"app"',
            app="TRUE",
        )
        broken = replace(machine, actions=machine.actions + (bug,))
        with self.assertRaises(plx_formal.FormalError) as caught:
            plx_formal.check_machine(broken)
        message = str(caught.exception)
        self.assertIn("AppOnlyAfterIdentity", message)
        self.assertIn("AppBeforeIdentity", message)

    def test_session_distinguishes_early_pending_splice_and_late_commit_close(self):
        machine = plx_formal.session_machine()
        cases = (
            ("EarlyStaleSplice", lambda a: replace(a, assign={**a.assign, "phase": '"epoch0"',
                                                             "keys": "TRUE", "usable": "TRUE"}),
             "PendingRefusalSplicesWithoutKeys"),
            ("InstallEpoch0", lambda a: replace(a, guard='phase = "authed"'), "EpochZeroRequiresAdmission"),
            ("ReplayStale", lambda a: replace(a, assign={**a.assign, "how": '"splice"'}), "ReplayClosesBeforeRekey"),
            ("ReplayMissingCache", lambda a: replace(a, assign={**a.assign, "how": '"splice"'}), "ReplayClosesBeforeRekey"),
            ("RekeyOk", lambda a: replace(a, guard=a.guard.replace('admission = "reserved"', 'admission = "missing"')),
             "BindingMeansRekeyedEpoch"),
        )
        for name, change, invariant in cases:
            with self.subTest(action=name):
                actions = tuple(change(a) if a.name == name else a for a in machine.actions)
                self.assertNotEqual(actions, machine.actions)
                with self.assertRaises(plx_formal.FormalError) as caught:
                    plx_formal.check_machine(replace(machine, actions=actions))
                self.assertIn(invariant, str(caught.exception))

    def test_pending_admission_correspondence_detects_removed_reservation_and_refusal(self):
        cases = (
            ("cache.reserve_pending(&entry, now, admit_copy)", "unchecked_pending_admission()", "early pending admission refuses"),
            ("if !fresh {", "if false {", "missing if !fresh"),
        )
        for before, after, message in cases:
            with self.subTest(anchor=before), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                for relative in plx_formal.CORRESPOND_FILES:
                    target = root / relative
                    target.parent.mkdir(parents=True, exist_ok=True)
                    target.write_text((plx_formal.ROOT / relative).read_text())
                target = root / "src/handshake/server.rs"
                source = target.read_text()
                self.assertIn(before, source)
                target.write_text(source.replace(before, after))
                with self.assertRaises(plx_formal.FormalError) as caught:
                    plx_formal.correspond(root)
                self.assertIn(message, str(caught.exception))

    def test_formula_parses_implication_and_membership(self):
        compiled = plx_formal.formula(
            'app => (phase = "app" /\\ epoch \\in {0, 1} /\\ ~binding)'
        )
        self.assertTrue(
            compiled.holds({"app": False, "phase": "idle", "epoch": 0, "binding": True})
        )
        self.assertTrue(
            compiled.holds({"app": True, "phase": "app", "epoch": 1, "binding": False})
        )
        self.assertFalse(
            compiled.holds({"app": True, "phase": "app", "epoch": 1, "binding": True})
        )

    def test_record_failure_cannot_roll_back_or_clear_poison(self):
        machine = plx_formal.records_machine()
        cases = (
            (plx_formal.act("RollbackReservation", 'phase = "failed" /\\ next # 0', next="0"),
             "ReservationIsNeverRolledBack"),
            (plx_formal.act("RollbackAllCounterCopies", 'phase = "failed" /\\ next # 0',
                           next="0", high="0", base="0", prior_end="0"),
             "ReservationIsNeverRolledBack"),
            (plx_formal.act("RollbackPublishedCounters", 'phase = "ready" /\\ next # 0',
                           next="0", high="0", base="0", prior_end="0"),
             "ReservationIsNeverRolledBack"),
            (plx_formal.act("ReviveAfterFailure", 'phase = "failed" /\\ poisoned', poisoned="FALSE"),
             "FailedBatchPoisonsPermanently"),
            (plx_formal.act("PublishBeforeSibling", 'phase = "reserved" /\\ remaining = 1',
                           phase='"ready"', published="TRUE"),
             "PublishOnlyWholeSuccess"),
        )
        for bad_action, invariant in cases:
            with self.subTest(action=bad_action.name), self.assertRaises(plx_formal.FormalError) as caught:
                plx_formal.check_machine(replace(machine, actions=machine.actions + (bad_action,)))
            self.assertIn(invariant, str(caught.exception))
            self.assertIn(bad_action.name, str(caught.exception))

    def test_record_reservation_history_survives_fresh_key_reset(self):
        machine = plx_formal.records_machine()
        rekey = next(action for action in machine.actions if action.name == "FreshKeyRekey")
        self.assertEqual(rekey.assign["next"], "0")
        for action in machine.actions:
            for epoch in (0, 1):
                ledger = f"reserved{epoch}"
                if ledger in action.assign:
                    self.assertIn(action.name, (f"Reserve1Epoch{epoch}", f"Reserve2Epoch{epoch}"))
                    self.assertIn(action.assign[ledger], (f"{ledger} + 1", f"{ledger} + 2"))
        report = plx_formal.check_machine(machine)
        self.assertIn("FreshKeyCanReuseSequence", report.witness_names)
        self.assertIn("RekeyKeepsPoison", report.witness_names)

    def test_fragment_completion_requires_all_bytes_and_clears_latch(self):
        machine = plx_formal.fragments_machine()
        cases = (
            (plx_formal.act("EmitPrefix", 'total = 3 /\\ cursor = 1 /\\ ~stopped',
                           total="0", cursor="0", frames="frames + 1", emitted="TRUE",
                           outcome='"complete"'),
             "EmitOnlyCompleteFrame"),
            (plx_formal.act("KeepOldLatch", "emitted /\\ ~stopped /\\ total = 0", total="1"),
             "CompletionClearsLatch"),
        )
        for bad_action, invariant in cases:
            with self.subTest(action=bad_action.name), self.assertRaises(plx_formal.FormalError) as caught:
                plx_formal.check_machine(replace(machine, actions=machine.actions + (bad_action,)))
            self.assertIn(invariant, str(caught.exception))
            self.assertIn(bad_action.name, str(caught.exception))

    def test_new_correspondence_contracts_detect_poison_and_latch_removal(self):
        cases = (
            ("src/crypto/session.rs", "self.next = 0;",
             "self.next = 0; self.poisoned = false;", "without clearing poison"),
            ("src/protocol/command.rs", "self.expected_total = None;",
             "/* completion latch reset removed */", "clears state before emission"),
        )
        for relative, before, after, message in cases:
            with self.subTest(file=relative), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                for source_path in plx_formal.CORRESPOND_FILES:
                    target = root / source_path
                    target.parent.mkdir(parents=True, exist_ok=True)
                    target.write_text((plx_formal.ROOT / source_path).read_text())
                target = root / relative
                source = target.read_text()
                self.assertEqual(source.count(before), 1)
                target.write_text(source.replace(before, after, 1))
                with self.assertRaises(plx_formal.FormalError) as caught:
                    plx_formal.correspond(root)
                self.assertIn(message, str(caught.exception))

    def test_mux_contracts_reject_early_release_cross_stream_abort_and_fin_bypass(self):
        machine = plx_formal.mux_machine()
        cases = (
            ("Fin0", lambda a: replace(a, assign={**a.assign, "charged0": "FALSE"}), "MuxOwnership0"),
            ("Reset0", lambda a: replace(a, assign={**a.assign, "task0": '"none"', "charged0": "FALSE",
                                                   "up0": "FALSE", "down0": "FALSE"}), "MuxResetKeepsSlotUntilExit0"),
            ("Reset0", lambda a: replace(a, assign={**a.assign, "task1": '"none"', "charged1": "FALSE",
                                                   "upload1": "FALSE", "up1": "FALSE", "down1": "FALSE"}), "MuxLocalEventsPreserveSibling"),
            ("DataDelivered0", lambda a: replace(a, guard=a.guard.replace("upload0 /\\ up0", "~upload0 /\\ up0")),
             "MuxDataRequiresUploadRoute0"),
            ("Open1", lambda a: replace(a, guard=a.guard.replace("capacity = 2 \\/ ~charged0", "capacity = 1 /\\ charged0")),
             "MuxCapacityCountsBothHalves"),
        )
        for prefix, change, invariant in cases:
            with self.subTest(action=prefix, invariant=invariant):
                actions = tuple(change(a) if a.name.startswith(prefix) else a for a in machine.actions)
                self.assertNotEqual(actions, machine.actions)
                with self.assertRaises(plx_formal.FormalError) as caught:
                    plx_formal.check_machine(replace(machine, actions=actions))
                self.assertIn(invariant, str(caught.exception))

    def test_identity_caller_rejects_gap_partial_cap_deadline_and_signature_bypasses(self):
        machine = plx_formal.identity_chunks_machine()
        cases = (
            ("IdentityPartial", {"phase": '"assembled"'}, "IdentityPartialCannotVerify"),
            ("IdentityWrongOffset", {"phase": '"completion"', "before_cursor": "cursor", "cursor": "incoming_end"},
             "IdentityAppendRequiresValidatedMetadata"),
            ("IdentityCapReject", {"phase": '"offset"', "total": "incoming_total"}, "IdentityBufferNeverExceedsCap"),
            ("IdentityChangedTotal", {"phase": '"offset"'}, "IdentityAppendRequiresValidatedMetadata"),
            ("IdentityEstablishmentTimeout", {"connect_sent": "TRUE"}, "IdentityFailureBlocksConnect"),
            ("IdentityBadSignature", {"phase": '"connect"', "connect_sent": "TRUE"}, "IdentityConnectWaitsForVerification"),
        )
        for name, assign, invariant in cases:
            with self.subTest(action=name):
                actions = tuple(replace(a, assign={**a.assign, **assign}) if a.name == name else a
                                for a in machine.actions)
                with self.assertRaises(plx_formal.FormalError) as caught:
                    plx_formal.check_machine(replace(machine, actions=actions))
                self.assertIn(invariant, str(caught.exception))

    def test_mux_carrier_teardown_waits_for_aborted_supervisors(self):
        machine = plx_formal.mux_machine()
        actions = tuple(replace(a, assign={**a.assign, "phase": '"closed"'})
                        if a.name == "CarrierTeardown" else a for a in machine.actions)
        with self.assertRaises(plx_formal.FormalError) as caught:
            plx_formal.check_machine(replace(machine, actions=actions))
        self.assertIn("MuxTeardownReleasesAllSlots", str(caught.exception))

    def test_source_limit_rejects_per_source_and_rotation_cap_bypasses(self):
        machine = plx_formal.source_limit_machine()
        cases = (
            (
                (
                    plx_formal.act(
                        "V4CapBypassTurn0",
                        'turn = 0 /\\ cap4 = 1 /\\ a0 /\\ ~a1',
                        a1="TRUE",
                        turn="1",
                    ),
                    plx_formal.act(
                        "V4CapBypassTurn1",
                        'turn = 1 /\\ cap4 = 1 /\\ a0 /\\ ~a1',
                        a1="TRUE",
                        turn="0",
                    ),
                ),
                "V4SourceNeverExceedsCap",
            ),
            (
                (
                    plx_formal.act(
                        "AggregateRotationBypassTurn0",
                        'turn = 0 /\\ aggcap = 4 /\\ b0 /\\ c /\\ d /\\ g /\\ ~e',
                        e="TRUE",
                        aggcount="aggcount + 1",
                        turn="1",
                    ),
                    plx_formal.act(
                        "AggregateRotationBypassTurn1",
                        'turn = 1 /\\ aggcap = 4 /\\ b0 /\\ c /\\ d /\\ g /\\ ~e',
                        e="TRUE",
                        aggcount="aggcount + 1",
                        turn="0",
                    ),
                ),
                "V6AggregateNeverExceedsCeiling",
            ),
            (
                (
                    plx_formal.act(
                        "AggregateCountBelowZero",
                        'turn = 0 /\\ aggcount = 0',
                        aggcount="aggcount - 1",
                        turn="1",
                    ),
                ),
                "AggregateCountStaysInBounds",
            ),
        )
        for bad_actions, invariant in cases:
            with self.subTest(invariant=invariant):
                with self.assertRaises(plx_formal.FormalError) as caught:
                    plx_formal.check_machine(replace(machine, actions=machine.actions + bad_actions))
            self.assertIn(invariant, str(caught.exception))

    def test_snapshot_assignments_read_pre_step_fields(self):
        copy = plx_formal._compile_rhs("source", {"source": 0, "destination": 1})
        self.assertEqual(copy(("relaying", "none")), "relaying")
        self.assertEqual(copy((False, True)), False)
        with self.assertRaises(plx_formal.FormalError):
            plx_formal._compile_rhs("unknown_field", {"source": 0})

    def test_mux_and_px1i_correspondence_detect_live_slot_and_parser_gate_removal(self):
        cases = (
            ("src/handshake/server.rs", "streams.tasks.get(&frame.stream_id)",
             "streams.tasks.remove(&frame.stream_id)", "without releasing the task slot early"),
            ("src/client/runtime.rs", "chunk.offset as usize != assembled.len()",
             "false", "PX1I caller authenticates"),
        )
        for relative, before, after, message in cases:
            with self.subTest(file=relative), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                for source_path in plx_formal.CORRESPOND_FILES:
                    target = root / source_path
                    target.parent.mkdir(parents=True, exist_ok=True)
                    target.write_text((plx_formal.ROOT / source_path).read_text())
                target = root / relative
                source = target.read_text()
                self.assertEqual(source.count(before), 1)
                target.write_text(source.replace(before, after, 1))
                with self.assertRaises(plx_formal.FormalError) as caught:
                    plx_formal.correspond(root)
                self.assertIn(message, str(caught.exception))

    def test_readme_names_every_invariant(self):
        text = (plx_formal.FORMAL / "README.md").read_text()
        for machine in plx_formal.machines():
            for item in machine.invariants:
                self.assertIn(item.name, text)

    def test_workflows_run_the_checker(self):
        formal = (plx_formal.ROOT / ".github/workflows/formal.yml").read_text()
        self.assertIn("python3 formal/plx_formal.py check", formal)
        self.assertIn("python3 formal/plx_formal.py correspond", formal)
        self.assertIn("python3 formal/plx_formal.py tlc --jar tla2tools.jar", formal)
        self.assertIn(
            "936a262061c914694dfd669a543be24573c45d5aa0ff20a8b96b23d01e050e88",
            formal,
        )
        ci = (plx_formal.ROOT / ".github/workflows/ci-pr.yml").read_text()
        self.assertIn("python3 -m unittest discover -s formal -p 'test_*.py'", ci)

    def test_ledger_matches_the_tree_and_rejects_a_new_file(self):
        plx_formal.check_ledger()
        files = plx_formal.rust_sources()
        files.add("src/brand_new.rs")
        with self.assertRaises(plx_formal.FormalError) as caught:
            plx_formal.check_ledger(files=files)
        self.assertIn("src/brand_new.rs", str(caught.exception))

    def test_correspondence_holds_and_catches_a_reorder(self):
        plx_formal.correspond()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for relative in plx_formal.CORRESPOND_FILES:
                source = plx_formal.ROOT / relative
                target = root / relative
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text(source.read_text())
            runtime = root / "src/client/runtime.rs"
            runtime.write_text(
                runtime.read_text().replace(
                    "verify_server_identity_payload_blocking(",
                    "identity_check_removed(",
                    1,
                )
            )
            with self.assertRaises(plx_formal.FormalError) as caught:
                plx_formal.correspond(root)
        self.assertIn("verify_server_identity_payload_blocking", str(caught.exception))

    def test_correspondence_rejects_unlocked_replay_cache_initialization(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for relative in plx_formal.CORRESPOND_FILES:
                source = plx_formal.ROOT / relative
                target = root / relative
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text(source.read_text())
            server = root / "src/handshake/server.rs"
            source = server.read_text()
            self.assertIn("slot.lock()", source)
            server.write_text(source.replace("slot.lock()", "unlocked_slot()", 1))
            with self.assertRaises(plx_formal.FormalError) as caught:
                plx_formal.correspond(root)
        self.assertIn("single-flight lock", str(caught.exception))

    def test_extract_fn_does_not_bind_a_longer_name(self):
        src = (
            "fn stage_insert_for_source() {\n"
            "    per_source_body\n"
            "}\n"
            "fn stage_insert() {\n"
            "    insert_body\n"
            "}\n"
        )
        body = plx_formal._extract_fn(src, "stage_insert")
        self.assertIn("insert_body", body)
        self.assertNotIn("per_source_body", body)
        generic = "fn read_server_identity_payload<T>(x: T) {\n    read_body\n}\n"
        self.assertIn("read_body", plx_formal._extract_fn(generic, "read_server_identity_payload"))


EXPECTED_INVARIANTS = {
    "ParallaXMux": {
        "MuxCapacityCountsBothHalves": "capacity = 1 => ~(charged0 /\\ charged1)",
        "MuxLocalEventsPreserveSibling": 'event # "teardown" => ((focus = 0 => (task1 = before_task1 /\\ upload1 = before_upload1 /\\ up1 = before_up1 /\\ down1 = before_down1 /\\ charged1 = before_charged1)) /\\ (focus = 1 => (task0 = before_task0 /\\ upload0 = before_upload0 /\\ up0 = before_up0 /\\ down0 = before_down0 /\\ charged0 = before_charged0)))',
        "MuxRejectedOpenAndCoverAreInert": 'event \\in {"DuplicateOpen", "CapacityReject", "Cover"} => (task0 = before_task0 /\\ upload0 = before_upload0 /\\ up0 = before_up0 /\\ down0 = before_down0 /\\ charged0 = before_charged0 /\\ task1 = before_task1 /\\ upload1 = before_upload1 /\\ up1 = before_up1 /\\ down1 = before_down1 /\\ charged1 = before_charged1)',
        "MuxTeardownReleasesAllSlots": 'phase = "closed" => (~charged0 /\\ ~charged1 /\\ ~up0 /\\ ~up1 /\\ ~down0 /\\ ~down1)',
        "MuxOwnership0": '(charged0 => task0 # "none") /\\ (task0 # "none" => charged0) /\\ (upload0 => charged0)',
        "MuxLiveHalfKeepsSlot0": "(up0 \\/ down0) => charged0",
        "MuxFinIsHalfClose0": 'event = "Fin" /\\ focus = 0 => (~upload0 /\\ charged0 /\\ task0 = before_task0 /\\ up0 = before_up0 /\\ down0 = before_down0)',
        "MuxDataRequiresUploadRoute0": 'event = "DataDelivered" /\\ focus = 0 => (upload0 /\\ up0 /\\ charged0)',
        "MuxResetKeepsSlotUntilExit0": 'event = "Reset" /\\ focus = 0 => (task0 = "cancelling" /\\ charged0 /\\ ~upload0)',
        "MuxOwnership1": '(charged1 => task1 # "none") /\\ (task1 # "none" => charged1) /\\ (upload1 => charged1)',
        "MuxLiveHalfKeepsSlot1": "(up1 \\/ down1) => charged1",
        "MuxFinIsHalfClose1": 'event = "Fin" /\\ focus = 1 => (~upload1 /\\ charged1 /\\ task1 = before_task1 /\\ up1 = before_up1 /\\ down1 = before_down1)',
        "MuxDataRequiresUploadRoute1": 'event = "DataDelivered" /\\ focus = 1 => (upload1 /\\ up1 /\\ charged1)',
        "MuxResetKeepsSlotUntilExit1": 'event = "Reset" /\\ focus = 1 => (task1 = "cancelling" /\\ charged1 /\\ ~upload1)',
    },
    "ParallaXIdentityChunks": {
        "IdentityBufferNeverExceedsCap": "cursor \\in {0, 1, 2, 3} /\\ total \\in {0, 1, 2, 3} /\\ ~(total < cursor)",
        "IdentityAppendRequiresValidatedMetadata": 'phase = "completion" => (total = incoming_total /\\ incoming_offset = before_cursor /\\ cursor = incoming_end /\\ incoming_len # 0 /\\ incoming_offset < cursor /\\ ~(total < cursor))',
        "IdentityPartialCannotVerify": 'phase \\in {"assembled", "verified", "connect"} => (total # 0 /\\ cursor = total)',
        "IdentityVerificationNeedsWholeBoundPayload": "verified => (binding /\\ total # 0 /\\ cursor = total)",
        "IdentityFailureBlocksConnect": 'phase = "failed" => ~connect_sent',
        "IdentityConnectWaitsForVerification": 'connect_sent => (phase = "connect" /\\ verified /\\ binding /\\ cursor = total /\\ total # 0)',
    },
    "ParallaXSources": {
        "V4SourceNeverExceedsCap": 'cap4 = 1 => ~(a0 /\\ a1)',
        "V6SourceNeverExceedsCap": 'cap6 = 1 => ~(b0 /\\ b1)',
        "V6AggregateNeverExceedsCeiling": '(aggcap = 4 => aggcount < 5) /\\ (aggcap = 8 => aggcount < 9)',
        "AggregateCountStaysInBounds": 'aggcount \\in {0, 1, 2, 3, 4, 5, 6, 7, 8}',
        "PerSourceRejectRequiresFullSource": '(last = "reject_a" => ((cap4 = 1 /\\ ((a0) \\/ (a1))) \\/ (cap4 = 2 /\\ ((a0 /\\ a1))))) /\\ (last = "reject_b" => ((cap6 = 1 /\\ ((b0) \\/ (b1))) \\/ (cap6 = 2 /\\ ((b0 /\\ b1)))))',
        "AggregateRejectRequiresFullAggregate": 'last = "reject_aggregate" => (aggcount = aggcap)',
        "AggregateDoesNotCountOutsideSource": 'f /\\ aggcount = 0 => last # "reject_aggregate"',
    },
    "ParallaXRecords": {
        "ReservedRangesNeverOverlap": 'phase = "reserved" => (base = prior_end /\\ base < next /\\ next = high)',
        "ReservationIsNeverRolledBack": "next = high /\\ (epoch = 0 => next = reserved0) /\\ (epoch = 1 => next = reserved1)",
        "FailedBatchPoisonsPermanently": "failed => poisoned",
        "PoisonedCannotDispatch": 'poisoned => (phase # "reserved" /\\ ~published)',
        "PublishOnlyWholeSuccess": 'published => (phase = "ready" /\\ remaining = 0 /\\ ~poisoned /\\ ~failed)',
        "RecordWindowIsBounded": "next \\in {0, 1, 2, 3} /\\ epoch \\in {0, 1} /\\ reserved0 \\in {0, 1, 2, 3} /\\ reserved1 \\in {0, 1, 2, 3}",
    },
    "ParallaXFragments": {
        "FragmentsStayWithinTotal": '(total = 0 => cursor = 0) /\\ (total # 0 => (cursor < total /\\ total \\in {1, 2, 3}))',
        "EmitOnlyCompleteFrame": 'emitted => (outcome = "complete" /\\ last_size = last_total /\\ last_total # 0 /\\ frames # 0)',
        "CompletionClearsLatch": 'outcome = "complete" => (total = 0 /\\ cursor = 0)',
        "RejectedChunkEmitsNothing": 'outcome = "error" => (stopped /\\ ~emitted)',
        "PartialChunkEmitsNothing": 'outcome = "partial" => (~emitted /\\ total # 0 /\\ cursor # 0)',
        "FrameCountIsBounded": "frames \\in {0, 1, 2}",
    },
    "ParallaXSession": {
        "AppOnlyAfterIdentity": 'app => (phase = "app" /\\ binding /\\ epoch = 1 /\\ usable /\\ keys)',
        "VerifiedImpliesBinding": 'phase \\in {"verified", "app"} => (binding /\\ epoch = 1 /\\ keys /\\ usable)',
        "RekeyedImpliesFreshCommit": 'phase = "rekeyed" => (replay = "inserted" /\\ binding /\\ epoch = 1 /\\ usable)',
        "ReplayClosesBeforeRekey": 'replay \\in {"replayed", "stale", "full", "source_quota", "missing"} => (phase = "rejected" /\\ epoch = 0 /\\ keys /\\ ~binding /\\ ~app /\\ ~usable /\\ how # "splice")',
        "PendingRefusalSplicesWithoutKeys": 'admission \\in {"stale", "committed_nonce", "committed_transcript", "duplicate_pending", "pending_full", "busy"} => (phase = "failed" /\\ how = "splice" /\\ epoch = 0 /\\ ~keys /\\ ~usable /\\ ~binding /\\ ~app)',
        "EpochZeroRequiresAdmission": 'keys => admission \\in {"reserved", "missing"}',
        "AdmittedStillHasNoKeys": 'phase = "admitted" => (admission \\in {"reserved", "missing"} /\\ epoch = 0 /\\ ~keys /\\ ~usable /\\ ~binding)',
        "IdleAndReconnectAreFresh": 'phase = "idle" => (epoch = 0 /\\ ~binding /\\ ~keys /\\ ~usable /\\ ~app /\\ admission = "none" /\\ replay = "none" /\\ how = "none")',
        "AuthedHasNoKeys": 'phase = "authed" => (epoch = 0 /\\ ~keys /\\ ~usable /\\ ~binding /\\ admission = "none" /\\ how = "none")',
        "PostAuthDegenerateDoesNotSplice": 'how = "degen" => (phase = "failed" /\\ ~keys /\\ ~usable /\\ epoch = 0 /\\ ~binding /\\ ~app)',
        "RekeyDegenerateStaysAtEpochZero": 'how = "rekey_degen" => (phase = "failed" /\\ epoch = 0 /\\ keys /\\ ~usable /\\ ~binding /\\ ~app /\\ replay = "inserted")',
        "SpliceIsTheInboundReject": 'how = "splice" => (phase = "failed" /\\ ~keys /\\ epoch = 0 /\\ ~binding)',
        "TerminalDropsUsableKeys": 'phase \\in {"rejected", "closed", "failed"} => (~usable /\\ ~app)',
        "UsableKeysImplyAuth": '(usable => keys) /\\ (keys => (phase # "idle"))',
        "EpochIsZeroOrOne": "epoch \\in {0, 1}",
        "RejectedOnlyAfterReplay": 'phase = "rejected" => replay \\in {"replayed", "stale", "full", "source_quota", "missing"}',
        "BindingMeansRekeyedEpoch": 'binding => (epoch = 1 /\\ admission = "reserved" /\\ replay = "inserted" /\\ phase \\in {"rekeyed", "verified", "app", "closed", "failed"})',
        "AttemptInBounds": "attempt \\in {0, 1, 2}",
    },
    "ParallaXReplay": {
        "OffStoresNothing": 'prot = "off" => (slot_n = "none" /\\ slot_t = "none" /\\ ~stored /\\ ~pruned)',
        "SlotIsPaired": '(slot_n = "none" /\\ slot_t = "none") \\/ (slot_n = "a" /\\ slot_t = "ta") \\/ (slot_n = "b" /\\ slot_t = "tb")',
        "InsertRecordsTheCandidate": 'kind = "insert" => (last = "inserted" /\\ stored /\\ cand_n = slot_n /\\ slot_n # "none")',
        "StaleIsNotAReplay": 'kind = "stale" => (last = "stale" /\\ ~stored)',
        "StaleCannotTakeReplay": 'scene \\in {"past", "future"} => kind # "replay"',
        "PastAndFutureAreStale": 'scene \\in {"past", "future"} /\\ n = 2 => (kind = "stale" /\\ last = "stale")',
        "EdgeAndSkewAreFresh": 'scene \\in {"edge", "skew"} /\\ n = 2 => (kind = "replay" /\\ last = "replayed")',
        "ReplayDoesNotRecord": 'kind = "replay" => (last = "replayed" /\\ ~stored /\\ slot_n # "none")',
        "ClashIsNotFull": 'scene = "transcript" => kind # "full"',
        "FullDoesNotEvict": 'kind = "full" => (last = "full" /\\ ~stored /\\ slot_n = "a" /\\ cand_n = "b")',
        "ProtectionOffIsInsert": 'prot = "off" /\\ kind # "none" => (kind = "off" /\\ last = "inserted")',
        "ExpireClearsTheSlot": 'kind = "expire" => (slot_n = "none" /\\ slot_t = "none" /\\ ~stored /\\ pruned)',
    },
    "ParallaXInbound": {
        "MissingSniOnlyAfterAuth": 'gate = "missing" => (record_ok /\\ material /\\ ~has_sni)',
        "UnauthorizedOnlyAfterSni": 'gate = "unauth" => (record_ok /\\ material /\\ has_sni /\\ ~sni_ok)',
        "AuthenticatedClearsEveryGate": 'gate = "ok" => (record_ok /\\ material /\\ has_sni /\\ sni_ok)',
        "AuthFailIsNotASniDecision": 'gate = "auth_fail" => (~record_ok \\/ ~material)',
    },
}


if __name__ == "__main__":
    unittest.main()
