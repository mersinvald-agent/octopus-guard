import json
import os
import sqlite3
import tempfile
import unittest
from contextlib import nullcontext
from pathlib import Path
from unittest.mock import patch

from octopus_guard import stall_recovery, stalls

HOME_RUN = "run_operator_chat_home_test"
PROVIDER = "world_provider_codex_home_test"
INTAKE = "system_service_input_example"
REAL_STOP = stall_recovery.stop_native
REAL_POSTCHECK = stall_recovery.postcheck


def write(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data))
    return path


class StallsTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name).resolve()
        self.home = self.base / "home"
        self.run = {"id": HOME_RUN, "status": "idle", "active_checkpoints": ["idle"],
                    "checkpoints": [{"id": "idle"}],
                    "interface_state": {PROVIDER: {"run_authoring_binding": {
                        "run": HOME_RUN, "provider_interface": PROVIDER,
                        "checkpoints": [{"role": "stable"}]}}}}
        self.state = self.run["interface_state"][PROVIDER]
        self.path = write(self.home / "state/runs" / (HOME_RUN + ".json"), self.run)
        self.proc = stalls.Process(100, 9, 50, 1000, "octopus-provider-opencodex-life", PROVIDER, False)

    def queue_row(self, seq=27, **extra):
        f = write(self.home / "interfaces" / PROVIDER / "deferred-provider-turn" / f"{seq}.json",
                  {"schema_version": 3, "source_movement_seq": seq, "run_id": HOME_RUN, "release": None, **extra})
        os.utime(f, (100, 100))
        return f

    def signals(self, process=None, db=None):
        process = process or self.proc
        return stalls.evidence(self.home, self.run, PROVIDER, {100: process}, db, now=1000, minimum_age=300)

    def test_deferred_requires_idle_without_children_and_exact_queue(self):
        self.queue_row()
        self.queue_row(28, release={"phase": "released"})
        self.queue_row(29, run_id="run_other")
        self.assertEqual(self.signals()[0]["deferred_sequences"], [27])
        self.run["status"] = "running"
        self.assertEqual(self.signals(), [])
        self.run["status"] = "idle"
        for children in (True, None):
            with self.subTest(children=children):
                from dataclasses import replace
                self.assertEqual(self.signals(replace(self.proc, children=children)), [])
        self.queue_row(30, source_movement_seq=31)
        self.assertEqual(self.signals(), [])

    def test_pending_through_exact_current_provider_artifact(self):
        label = "interface.artifact.output"
        reference, artifact, content = "a"*64, "b"*64, "c"*64
        self.state["last_authored_artifact"] = label + ":" + reference
        folder = self.home / "ledger/blobs"
        write(folder / artifact, {"label": label, "payload_content_hash": content})
        continuity = {"schema_version": 1, "run": HOME_RUN, "provider_interface": PROVIDER,
                      "pending": {"kind": "dynamic_tool"}}
        write(folder / content, {"codex_continuity": continuity})
        with sqlite3.connect(":memory:") as db:
            db.execute("CREATE TABLE movements(seq, artifact_id, from_id, artifact_label, artifact_content, runtime_run)")
            db.execute("INSERT INTO movements VALUES(1,?,?,?,?,?)", (label+":"+reference, PROVIDER, label, artifact, HOME_RUN))
            self.assertEqual(self.signals(db=db)[0]["kind"], "orphaned_continuity_pending")
            self.state["run_authoring_binding"]["checkpoints"].append({"role": "result_input"})
            self.assertEqual(self.signals(db=db), [])
            self.state["run_authoring_binding"]["checkpoints"].pop()
            db.execute("UPDATE movements SET from_id='world_provider_other'")
            self.assertEqual(self.signals(db=db), [])

    def test_ledger_rejects_wal_without_sidecars(self):
        path = self.home / "ledger/ledger-index.sqlite"
        path.parent.mkdir()
        path.write_bytes(b"SQLite format 3\0" + b"\0\0\x02\x02")
        with self.assertRaisesRegex(ValueError, "sidecars"):
            stalls.ledger(self.home)
        self.assertEqual([f.name for f in path.parent.iterdir()], [path.name])

    def test_telegram_buttons_check(self):
        cfg = {"input_messages": {"telegram.event.bad": {"request_context_fields": {"message": "object"}},
                                  "telegram.event.good": {"request_context_fields": {"chat": "object"}},
                                  "operator.input": {"request_context_fields": {"message": "object"}}}}
        write(self.home / "registry/interface" / PROVIDER / "interface.json",
              {"interface_driver_config": {"private_config": cfg}})
        incidents, cores = stalls.static_telegram(self.home)
        self.assertEqual(cores, {PROVIDER})
        self.assertEqual([i["label"] for i in incidents], ["telegram.event.bad"])

    def test_cpu_requires_same_process_and_unchanged_old_pending(self):
        hz = os.sysconf("SC_CLK_TCK")
        a = stalls.Process(100, 1, 780*hz, 1200, stalls.INTAKE, INTAKE, False)
        b = stalls.Process(100, 1, a.ticks + 2*hz, 1203, stalls.INTAKE, INTAKE, False)
        old = {INTAKE: (22, 17, 99, 100*10**9)}
        def run(p, marker):
            return stalls.cpu_spins({100:a}, {100:p}, old, marker, 3, 1000, percent=50, stall_age=600)
        self.assertEqual(run(b, old)[0]["pid"], 100)
        self.assertEqual(run(b, {INTAKE: (23, 17, 99, 100*10**9)}), [])
        from dataclasses import replace
        self.assertEqual(run(replace(b, start=2), old), [])
        self.assertEqual(run(replace(b, ticks=a.ticks + hz//10), old), [])

    def test_intake_marker_requires_pending_and_cursor(self):
        f = write(self.home / "interfaces" / INTAKE / "input-state.json",
                  {"completed_through": 7, "pending": {"source": {"movement": 8}}})
        self.assertIsNone(stalls.intake_marker(self.home, INTAKE))
        write(f.parent / "ledger-cursor.input.json", {"seq": 12, "offset": 100})
        self.assertEqual(stalls.intake_marker(self.home, INTAKE)[:3], (12,7,100))
        write(f, {"completed_through": 7, "pending": None})
        self.assertIsNone(stalls.intake_marker(self.home, INTAKE))


class RecoveryTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name).resolve()
        self.home, self.state = root / "home", root / "guard"
        self.state.mkdir()
        (self.home / "ledger").mkdir(parents=True)
        with sqlite3.connect(self.home / "ledger/ledger-index.sqlite") as db:
            db.execute("CREATE TABLE movements(seq)")
        self.incident = {"kind":"orphaned_continuity_pending", "run_id":HOME_RUN,
                         "interface":PROVIDER, "pid":100,"process_start_ticks":9}
        self.journal = self.state / "stall-recovery.json"
        self.start_patch("diagnose", return_value={"ok":True,"incidents":[self.incident]})
        self.service = self.start_patch("healthy", return_value=True)
        self.current = self.start_patch("current_evidence", return_value=[self.incident])
        self.stop = self.start_patch("stop_native", return_value={"accepted":True,"control_id":None})
        self.start_patch("postcheck", return_value={"confirmed":True,"pending_cleared":True})
        guard = self.start_patch("Paired")
        guard.return_value.locked.return_value = nullcontext()
        self.guard = type("Guard", (), {"_locked": staticmethod(nullcontext)})()

    def start_patch(self, name, **kw):
        p = patch.object(stall_recovery, name, **kw)
        self.addCleanup(p.stop)
        return p.start()

    def recover(self, apply=False):
        return stall_recovery.recover(self.home, self.state, target=HOME_RUN, apply=apply,
                                      binary="/bin/false", guard=self.guard)

    def test_dry_run_not_calling_stop_or_writing_journal(self):
        self.assertTrue(self.recover()["ok"])
        self.stop.assert_not_called()
        self.assertFalse(self.journal.exists())

    def test_apply_and_per_run_cooldown(self):
        result = self.recover(True)
        self.assertTrue(result["ok"])
        self.assertEqual(self.stop.call_args.args[2], HOME_RUN)
        self.assertEqual(self.journal.stat().st_mode & 0o777, 0o600)
        self.assertEqual(json.loads(self.journal.read_text())["attempts"][0]["outcome"], "confirmed")
        self.assertEqual(self.recover(True)["reason"], "cooldown")
        self.assertEqual(self.stop.call_count, 1)

    def test_active_tx_and_lost_evidence_fail_closed(self):
        active = write(self.state / "active/tx-fixture.json", {})
        self.assertIn("transaction",self.recover(True)["reason"])
        active.unlink()
        self.current.return_value = []
        self.assertIn("no longer confirmed",self.recover(True)["reason"])
        self.stop.assert_not_called()
        self.assertFalse(self.journal.exists())

    def test_cancel_if_service_unhealthy(self):
        self.service.return_value = False
        self.assertFalse(self.recover(True)["ok"])
        self.stop.assert_not_called()

    def test_postcheck_needs_clearance_not_just_ack(self):
        selected = {**self.incident, "kind":"stalled_deferred_provider_turn",
                    "deferred_sequences":[27]}
        # The first poll has an ack but still contains the old queue entry;
        # only the second poll sees the release.
        write(self.home / "state/runs" / (HOME_RUN + ".json"),
              {"id":HOME_RUN,"interface_state":{PROVIDER:{}}})
        with patch.object(stall_recovery, "control_ack", return_value=51), \
             patch.object(stall_recovery, "queue", side_effect=[{27:100}, {}]) as queued, \
             patch.object(stall_recovery.time, "sleep"):
            import time
            result = REAL_POSTCHECK(self.home, selected, [selected], 45,
                                    {"control_id":"control_test"}, time.monotonic()+5)
        self.assertTrue(result["confirmed"])
        self.assertEqual(result["deferred_released"], [27])
        self.assertEqual(queued.call_count, 2)

    def test_exact_native_command_and_no_auto_start(self):
        import subprocess
        with patch.object(stall_recovery.subprocess, "run", return_value=subprocess.CompletedProcess(
                [], 0, '{"controlId":"control_0123456789abcdef0123456789abcdef"}', "")) as call:
            result = REAL_STOP(self.home, "/bin/false", HOME_RUN, 35)
        self.assertTrue(result["accepted"])
        self.assertEqual(call.call_args.args[0],
                         ["/bin/false","stop",HOME_RUN,"--home",str(self.home),"--json","--no-start"])
