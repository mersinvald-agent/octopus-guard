"""Unit and integration tests for provider crash-loop, cursor-lag, poison-pill detection, and quarantine."""

from __future__ import annotations

import hashlib
import io
import json
import os
import sqlite3
import tempfile
import time
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from typing import Any

from octopus_guard.cli import main as cli_main
from octopus_guard.guard import OctopusGuard
from octopus_guard.provider_health import (
    check_provider_health,
    detect_deferred_turn_poison_pills,
    detect_provider_crash_loops,
    detect_provider_cursor_lag,
    quarantine_poison_pills,
)
from octopus_guard.stalls import Process
from tests.helpers import build_fake_home, write_fake_octopus_cli

HOME_IFACE = "world_provider_antigravity_home_fc786ba547b88b23f64c8c4f"
RETIRED_HOME_IFACE = "world_provider_antigravity_home_793244bfbb447054fd5d4764"
WORKER_IFACE = "world_provider_codex_d2aea59148969d54da5006d5"
HOME_RUN_ID = "run_operator_chat_home_fc786ba547b88b23f64c8c4f"


def _set_mtime(path: Path, ts: float) -> None:
    os.utime(path, (ts, ts))


def _write_json(path: Path, data: Any, *, mtime: float | None = None) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    if mtime is not None:
        _set_mtime(path, mtime)
    return path


def _write_stderr_log(
    home: Path,
    iface: str,
    *,
    ts: float,
    pid: int,
    counter: int = 1,
    content: str = "",
) -> Path:
    ns = int(ts * 1_000_000_000)
    path = home / "interfaces" / iface / f"interface-life.stderr.{ns}.{pid}.{counter}.log"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    _set_mtime(path, ts)
    return path


def _write_deferred_turn(
    home: Path,
    iface: str,
    seq: int,
    *,
    run_id: str = HOME_RUN_ID,
    release: Any = None,
    mtime: float,
    raw_text: str | None = None,
) -> Path:
    path = home / "interfaces" / iface / "deferred-provider-turn" / f"{seq}.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    if raw_text is not None:
        path.write_text(raw_text, encoding="utf-8")
        _set_mtime(path, mtime)
        return path
    return _write_json(
        path,
        {
            "schema_version": 3,
            "source_movement_seq": seq,
            "run_id": run_id,
            "release": release,
        },
        mtime=mtime,
    )


def _write_emitted_turn_error(
    home: Path,
    iface: str,
    source_seq: int,
    *,
    will_retry: bool = False,
    message: str = "provider current run changed its profile-derived authoring topology",
) -> Path:
    emitted_dir = home / "interfaces" / iface / "emitted"
    emitted_dir.mkdir(parents=True, exist_ok=True)
    payload_obj = {
        "additional_details": {"source_movement_seq": source_seq},
        "label": "turn.error",
        "message": message,
        "will_retry": will_retry,
    }
    payload_bytes = json.dumps(payload_obj, sort_keys=True).encode("utf-8")
    payload_hash = hashlib.sha256(payload_bytes).hexdigest()
    payload_path = emitted_dir / f"turn_error-{payload_hash}.payload"
    payload_path.write_bytes(payload_bytes)
    art_obj = {
        "label": "turn.error",
        "payload_path": str(payload_path),
        "payload_content_hash": payload_hash,
    }
    art_bytes = json.dumps(art_obj, sort_keys=True).encode("utf-8")
    art_hash = hashlib.sha256(art_bytes).hexdigest()
    art_path = emitted_dir / f"turn_error-{art_hash}.artifact.json"
    art_path.write_bytes(art_bytes)
    return art_path


def _create_ledger_db(home: Path, rows: list[dict[str, Any]]) -> Path:
    db_path = home / "ledger" / "ledger-index.sqlite"
    db_path.parent.mkdir(parents=True, exist_ok=True)
    db = sqlite3.connect(db_path)
    try:
        db.execute(
            """CREATE TABLE movements(
                seq INTEGER PRIMARY KEY,
                lamport INTEGER NOT NULL,
                recorded_at_unix_ms INTEGER NOT NULL,
                trace TEXT NOT NULL,
                kind TEXT NOT NULL,
                mark TEXT,
                from_kind TEXT NOT NULL,
                from_id TEXT NOT NULL,
                to_kind TEXT NOT NULL,
                to_id TEXT NOT NULL,
                artifact_id TEXT,
                artifact_label TEXT,
                artifact_content TEXT,
                runtime_run TEXT,
                runtime_checkpoint TEXT,
                runtime_interface TEXT,
                start_offset INTEGER,
                end_offset INTEGER
            )"""
        )
        db.execute("CREATE INDEX idx_mv_to ON movements(to_kind, to_id, seq)")
        db.execute("CREATE INDEX idx_mv_from ON movements(from_kind, from_id, seq)")
        for row in rows:
            db.execute(
                """INSERT INTO movements(
                    seq, lamport, recorded_at_unix_ms, trace, kind, mark,
                    from_kind, from_id, to_kind, to_id, artifact_id,
                    artifact_label, artifact_content, runtime_run,
                    runtime_checkpoint, runtime_interface, start_offset, end_offset
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    row["seq"],
                    row.get("lamport", row["seq"]),
                    row.get("recorded_at_unix_ms", 0),
                    row.get("trace", "t1"),
                    row.get("kind", "InterfaceOutbound"),
                    row.get("mark"),
                    row.get("from_kind", "interface"),
                    row.get("from_id", "system_room_home"),
                    row.get("to_kind", "interface"),
                    row.get("to_id", HOME_IFACE),
                    row.get("artifact_id"),
                    row.get("artifact_label"),
                    row.get("artifact_content"),
                    row.get("runtime_run"),
                    row.get("runtime_checkpoint"),
                    row.get("runtime_interface"),
                    row.get("start_offset", 0),
                    row.get("end_offset", 10),
                ),
            )
        db.commit()
    finally:
        db.close()
    return db_path


def _write_blob_turn_error(home: Path, source_seq: int, *, will_retry: bool = False) -> str:
    blobs = home / "ledger" / "blobs"
    blobs.mkdir(parents=True, exist_ok=True)
    payload_obj = {
        "additional_details": {"source_movement_seq": source_seq},
        "label": "turn.error",
        "message": "fatal turn error in ledger blob",
        "will_retry": will_retry,
    }
    payload_bytes = json.dumps(payload_obj, sort_keys=True).encode("utf-8")
    payload_hash = hashlib.sha256(payload_bytes).hexdigest()
    (blobs / payload_hash).write_bytes(payload_bytes)
    manifest_obj = {
        "label": "turn.error",
        "payload_content_hash": payload_hash,
    }
    manifest_bytes = json.dumps(manifest_obj, sort_keys=True).encode("utf-8")
    manifest_hash = hashlib.sha256(manifest_bytes).hexdigest()
    (blobs / manifest_hash).write_bytes(manifest_bytes)
    return manifest_hash


def _write_movements_jsonl(home: Path, records: list[dict[str, Any]], *, pad_bytes: int = 0) -> Path:
    path = home / "ledger" / "movements.jsonl"
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as fh:
        if pad_bytes > 0:
            filler = json.dumps({"seq": 1, "recorded_at_unix_ms": 1000, "padding": "x" * 200}) + "\n"
            written = 0
            while written < pad_bytes:
                fh.write(filler)
                written += len(filler)
        for rec in records:
            fh.write(json.dumps(rec) + "\n")
    return path


class TestProviderCrashLoops(unittest.TestCase):
    def test_home_distinct_pids_triggers_crash_loop(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "home"
            now = 1_766_000_000.0
            for idx, pid in enumerate((1001, 1002, 1003)):
                _write_stderr_log(
                    home,
                    HOME_IFACE,
                    ts=now - (300 - idx * 60),
                    pid=pid,
                    content=f"WARN provider restarting pid={pid}\n",
                )
            incidents, meta = detect_provider_crash_loops(home, now=now)
            self.assertEqual(len(incidents), 1)
            inc = incidents[0]
            self.assertEqual(inc["kind"], "provider_crash_loop")
            self.assertEqual(inc["severity"], "crit")
            self.assertEqual(inc["interface"], HOME_IFACE)
            self.assertEqual(inc["recent_stderr_count"], 3)
            self.assertEqual(inc["distinct_pids"], 3)
            self.assertIn("pid=1003", inc["latest_stderr_tail"])
            self.assertEqual(meta["checked_interfaces"], 1)

    def test_home_fatal_error_triggers_crash_loop(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "home"
            now = 1_766_000_000.0
            _write_stderr_log(
                home,
                HOME_IFACE,
                ts=now - 120,
                pid=2001,
                content=(
                    "octopus-provider-opencodex-life failed: "
                    "provider current run changed its profile-derived authoring topology\n"
                ),
            )
            incidents, _ = detect_provider_crash_loops(home, now=now)
            self.assertEqual(len(incidents), 1)
            self.assertEqual(incidents[0]["severity"], "crit")
            self.assertIn("provider_life_failed", incidents[0]["fatal_matches"])

    def test_home_single_clean_log_and_old_logs_no_false_positive(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "home"
            now = 1_766_000_000.0
            # Old crashes outside 60-minute window must be ignored.
            for idx in range(5):
                _write_stderr_log(
                    home,
                    HOME_IFACE,
                    ts=now - 5000 - idx * 60,
                    pid=3000 + idx,
                    content="octopus-provider-opencodex-life failed: old crash\n",
                )
            # Current healthy process log.
            _write_stderr_log(
                home,
                HOME_IFACE,
                ts=now - 600,
                pid=3999,
                content="WARN slow provider handoff elapsed_ms=120\n",
            )
            incidents, _ = detect_provider_crash_loops(home, now=now)
            self.assertEqual(incidents, [])

    def test_home_single_recovered_crash_no_false_positive(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "home"
            now = 1_766_000_000.0
            _write_stderr_log(
                home,
                HOME_IFACE,
                ts=now - 1800,
                pid=4001,
                content="provider could not resume queued movement\n",
            )
            _write_stderr_log(
                home,
                HOME_IFACE,
                ts=now - 1200,
                pid=4002,
                content="INFO recovered cleanly\n",
            )
            incidents, _ = detect_provider_crash_loops(home, now=now)
            self.assertEqual(incidents, [])

    def test_non_home_idle_recycles_no_false_positive(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "home"
            now = 1_766_000_000.0
            for idx in range(4):
                _write_stderr_log(
                    home,
                    WORKER_IFACE,
                    ts=now - 300 + idx * 30,
                    pid=5000 + idx,
                    content="WARN slow provider handoff\nERROR skill permission denied\n",
                )
            incidents, _ = detect_provider_crash_loops(home, now=now, include_all_providers=True)
            self.assertEqual(incidents, [])

    def test_non_home_fatal_loop_warns_without_failing_crit_gate(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "home"
            now = 1_766_000_000.0
            for idx in range(2):
                _write_stderr_log(
                    home,
                    WORKER_IFACE,
                    ts=now - 200 + idx * 60,
                    pid=6000 + idx,
                    content="thread 'main' panicked at FailedClosed\n",
                )
            report = check_provider_health(
                home,
                now=now,
                include_all_providers=True,
                processes_fn=lambda _: {},
            )
            self.assertTrue(report["ok"])
            self.assertEqual(report["critical_count"], 0)
            self.assertEqual(report["warning_count"], 1)
            self.assertEqual(report["incidents"][0]["kind"], "provider_crash_loop")
            self.assertEqual(report["incidents"][0]["severity"], "warn")


class TestProviderCursorLag(unittest.TestCase):
    def test_idle_home_and_retired_home_no_false_positive(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "home"
            now = 1_766_000_000.0
            _write_json(
                home / "interfaces" / HOME_IFACE / "ledger-cursor.json",
                {"seq": 310512, "offset": 586407124},
                mtime=now - 3600,
            )
            _write_json(
                home / "interfaces" / RETIRED_HOME_IFACE / "ledger-cursor.json",
                {"seq": 10959, "offset": 10000},
                mtime=now - 86400 * 10,
            )
            _write_movements_jsonl(
                home,
                [
                    {
                        "seq": 311078,
                        "recorded_at_unix_ms": int((now - 10) * 1000),
                        "from": {"Interface": "system_worker_x"},
                        "to": {"Interface": WORKER_IFACE},
                    }
                ],
            )
            _create_ledger_db(
                home,
                [
                    {
                        "seq": 311078,
                        "recorded_at_unix_ms": int((now - 10) * 1000),
                        "to_id": WORKER_IFACE,
                    }
                ],
            )
            report = check_provider_health(home, now=now, processes_fn=lambda _: {})
            self.assertTrue(report["ok"])
            self.assertEqual(report["incidents"], [])
            self.assertEqual(report["checks"]["provider_cursor_lag"]["tail_seq"], 311078)

    def test_fresh_arrival_after_long_idle_no_false_positive(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "home"
            now = 1_766_000_000.0
            # Cursor hasn't moved for 2 hours because Home was idle.
            _write_json(
                home / "interfaces" / HOME_IFACE / "ledger-cursor.json",
                {"seq": 310512, "offset": 586407124},
                mtime=now - 7200,
            )
            # A new user message arrived just 15 seconds ago!
            _write_movements_jsonl(
                home,
                [
                    {
                        "seq": 310520,
                        "recorded_at_unix_ms": int((now - 15) * 1000),
                        "to": {"Interface": HOME_IFACE},
                    }
                ],
            )
            _create_ledger_db(
                home,
                [
                    {
                        "seq": 310520,
                        "recorded_at_unix_ms": int((now - 15) * 1000),
                        "to_id": HOME_IFACE,
                    }
                ],
            )
            report = check_provider_health(home, now=now, processes_fn=lambda _: {})
            self.assertTrue(report["ok"])
            self.assertEqual(report["incidents"], [])

    def test_unconsumed_home_movement_via_sqlite_triggers_lag(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "home"
            now = 1_766_000_000.0
            _write_json(
                home / "interfaces" / HOME_IFACE / "ledger-cursor.json",
                {"seq": 293285, "offset": 500000000},
                mtime=now - 1800,
            )
            _write_movements_jsonl(
                home,
                [
                    {
                        "seq": 295000,
                        "recorded_at_unix_ms": int((now - 30) * 1000),
                        "to": {"Interface": WORKER_IFACE},
                    }
                ],
            )
            _create_ledger_db(
                home,
                [
                    {
                        "seq": 293290,
                        "recorded_at_unix_ms": int((now - 1200) * 1000),
                        "to_id": HOME_IFACE,
                    },
                    {
                        "seq": 295000,
                        "recorded_at_unix_ms": int((now - 30) * 1000),
                        "to_id": WORKER_IFACE,
                    },
                ],
            )
            report = check_provider_health(home, now=now, processes_fn=lambda _: {})
            self.assertFalse(report["ok"])
            self.assertEqual(len(report["incidents"]), 1)
            inc = report["incidents"][0]
            self.assertEqual(inc["kind"], "provider_cursor_lag")
            self.assertEqual(inc["severity"], "crit")
            self.assertEqual(inc["cursor_seq"], 293285)
            self.assertEqual(inc["tail_seq"], 295000)
            self.assertEqual(inc["pending_to_count"], 1)
            self.assertEqual(inc["oldest_pending_seq"], 293290)
            self.assertIn("unconsumed_to_movements", inc["corroborating"])

    def test_movements_tail_fallback_reads_end_of_large_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "home"
            now = 1_766_000_000.0
            _write_json(
                home / "interfaces" / HOME_IFACE / "ledger-cursor.json",
                {"next_seq": 500},
                mtime=now - 1500,
            )
            # Pad > 100 KiB so the 64 KiB tail seek path is exercised without sqlite.
            _write_movements_jsonl(
                home,
                [
                    {
                        "seq": 505,
                        "recorded_at_unix_ms": int((now - 1000) * 1000),
                        "to": {"Interface": HOME_IFACE},
                    },
                    {
                        "seq": 510,
                        "recorded_at_unix_ms": int((now - 50) * 1000),
                        "to": {"Interface": WORKER_IFACE},
                    },
                ],
                pad_bytes=120_000,
            )
            incidents, meta = detect_provider_cursor_lag(home, now=now)
            self.assertEqual(len(incidents), 1)
            self.assertEqual(incidents[0]["cursor_seq"], 500)
            self.assertEqual(incidents[0]["tail_seq"], 510)
            self.assertEqual(meta["interfaces"][HOME_IFACE]["pending_source"], "movements_tail")

    def test_corroborated_by_deferred_turn_with_large_seq_lag(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "home"
            now = 1_766_000_000.0
            _write_json(
                home / "interfaces" / HOME_IFACE / "ledger-cursor.json",
                {"seq": 1000},
                mtime=now - 1200,
            )
            _write_movements_jsonl(
                home,
                [{"seq": 1350, "recorded_at_unix_ms": int((now - 5) * 1000), "to": {"Interface": WORKER_IFACE}}],
            )
            incidents, _ = detect_provider_cursor_lag(
                home,
                now=now,
                deferred_interfaces={HOME_IFACE},
            )
            self.assertEqual(len(incidents), 1)
            self.assertIn("deferred_provider_turn", incidents[0]["corroborating"])


class TestDeferredTurnPoisonPillsAndQuarantine(unittest.TestCase):
    def test_terminal_error_via_emitted_triggers_immediately(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "home"
            now = 1_766_000_000.0
            # Only 20s old, yet terminal turn.error (will_retry=false) is already emitted!
            _write_deferred_turn(home, HOME_IFACE, 288390, mtime=now - 20)
            _write_emitted_turn_error(home, HOME_IFACE, 288390, will_retry=False)

            incidents, _ = detect_deferred_turn_poison_pills(home, now=now, processes_fn=lambda _: {})
            self.assertEqual(len(incidents), 1)
            inc = incidents[0]
            self.assertEqual(inc["kind"], "deferred_turn_poison_pill")
            self.assertEqual(inc["severity"], "crit")
            self.assertEqual(inc["interface"], HOME_IFACE)
            self.assertEqual(inc["seq"], 288390)
            self.assertTrue(inc["terminal_error_found"])
            self.assertEqual(inc["terminal_error"]["source"], "emitted")

    def test_terminal_error_via_sqlite_triggers_immediately(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "home"
            now = 1_766_000_000.0
            _write_deferred_turn(home, HOME_IFACE, 288390, mtime=now - 10)
            digest = _write_blob_turn_error(home, 288390, will_retry=False)
            _create_ledger_db(
                home,
                [
                    {
                        "seq": 288395,
                        "recorded_at_unix_ms": int((now - 5) * 1000),
                        "from_kind": "interface",
                        "from_id": HOME_IFACE,
                        "to_id": "system_room_home",
                        "artifact_label": "turn.error",
                        "artifact_content": digest,
                    }
                ],
            )
            report = check_provider_health(home, now=now, processes_fn=lambda _: {})
            self.assertFalse(report["ok"])
            self.assertEqual(len(report["incidents"]), 1)
            self.assertTrue(report["incidents"][0]["terminal_error_found"])
            self.assertEqual(report["incidents"][0]["terminal_error"]["source"], "ledger_index")

    def test_retryable_turn_error_fresh_file_no_false_positive(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "home"
            now = 1_766_000_000.0
            _write_deferred_turn(home, HOME_IFACE, 288391, mtime=now - 45)
            _write_emitted_turn_error(home, HOME_IFACE, 288391, will_retry=True)
            incidents, _ = detect_deferred_turn_poison_pills(home, now=now, processes_fn=lambda _: {})
            self.assertEqual(incidents, [])

    def test_stale_deferred_file_triggers_when_no_active_turn(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "home"
            now = 1_766_000_000.0
            _write_deferred_turn(home, WORKER_IFACE, 400123, mtime=now - 450)
            incidents, _ = detect_deferred_turn_poison_pills(home, now=now, processes_fn=lambda _: {})
            self.assertEqual(len(incidents), 1)
            self.assertEqual(incidents[0]["seq"], 400123)
            self.assertFalse(incidents[0]["terminal_error_found"])
            self.assertGreaterEqual(incidents[0]["age_seconds"], 450)

    def test_active_long_running_turn_no_false_positive(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "home"
            now = 1_766_000_000.0
            run_id = "run_long_build_1234"
            _write_json(home / "state" / "runs" / f"{run_id}.json", {"id": run_id, "status": "running"})
            _write_deferred_turn(home, WORKER_IFACE, 400200, run_id=run_id, mtime=now - 600)
            active_proc = Process(
                pid=9999,
                start=100,
                ticks=500,
                uptime=1000.0,
                kind="octopus-provider-codex-life",
                interface=WORKER_IFACE,
                children=True,
            )
            incidents, meta = detect_deferred_turn_poison_pills(
                home,
                now=now,
                processes_fn=lambda _: {9999: active_proc},
            )
            self.assertEqual(incidents, [])
            self.assertEqual(len(meta["active_deferred_turns"]), 1)
            self.assertEqual(meta["active_deferred_turns"][0]["seq"], 400200)

    def test_quarantine_dry_run_and_apply_safety(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            home = build_fake_home(root)
            state_dir = root / "guard-state"
            now = time.time()

            # 1 confirmed poison pill + 1 unconfirmed stale deferred turn.
            confirmed_path = _write_deferred_turn(home, HOME_IFACE, 288390, mtime=now - 600)
            _write_emitted_turn_error(home, HOME_IFACE, 288390, will_retry=False)
            unconfirmed_path = _write_deferred_turn(home, HOME_IFACE, 288399, mtime=now - 600)

            # Dry-run: creates no quarantine dir or state dir, classifies both cleanly.
            dry = quarantine_poison_pills(home, state_dir=state_dir, apply=False, processes_fn=lambda _: {})
            self.assertTrue(dry["ok"])
            self.assertTrue(dry["dry_run"])
            self.assertEqual(len(dry["eligible"]), 1)
            self.assertEqual(dry["eligible"][0]["seq"], 288390)
            self.assertEqual(len(dry["skipped_unconfirmed"]), 1)
            self.assertEqual(dry["skipped_unconfirmed"][0]["seq"], 288399)
            self.assertTrue(confirmed_path.is_file())
            self.assertFalse((home / "tmp" / "quarantined-deferred-provider-turn").exists())
            self.assertFalse(state_dir.exists())

            # Refusal when target provider process is still running.
            running_proc = Process(
                pid=12345,
                start=10,
                ticks=10,
                uptime=100.0,
                kind="octopus-provider-opencodex-life",
                interface=HOME_IFACE,
                children=False,
            )
            refused_running = quarantine_poison_pills(
                home,
                state_dir=state_dir,
                apply=True,
                processes_fn=lambda _: {12345: running_proc},
            )
            self.assertFalse(refused_running["ok"])
            self.assertIn("still running", refused_running["reason"])
            self.assertTrue(confirmed_path.is_file())

            # Refusal during an active Guard transaction.
            guard = OctopusGuard(state_dir=state_dir, unit_status_fn=lambda _: {"active": True, "main_pid": 42})
            tx = guard.begin(ttl=120, reason="active change", home=home, no_timer=True)
            refused_tx = quarantine_poison_pills(
                home,
                state_dir=state_dir,
                apply=True,
                guard=guard,
                processes_fn=lambda _: {},
            )
            self.assertFalse(refused_tx["ok"])
            self.assertIn("active guard or paired transaction", refused_tx["reason"])
            self.assertTrue(confirmed_path.is_file())

            # Clear the active tx so --apply can proceed with stopped provider.
            (state_dir / "active" / f"{tx['tx_id']}.json").unlink()

            applied = quarantine_poison_pills(
                home,
                state_dir=state_dir,
                apply=True,
                guard=guard,
                processes_fn=lambda _: {},
            )
            self.assertTrue(applied["ok"])
            self.assertFalse(applied["dry_run"])
            self.assertEqual(len(applied["quarantined"]), 1)
            moved = applied["quarantined"][0]
            self.assertFalse(confirmed_path.exists())
            self.assertTrue(Path(moved["destination"]).is_file())
            self.assertEqual(
                Path(moved["destination"]).name,
                f"{HOME_IFACE}-288390.json",
            )
            # Unconfirmed file MUST remain untouched!
            self.assertTrue(unconfirmed_path.is_file())
            # Audit event recorded in history.jsonl.
            history_lines = (state_dir / "history.jsonl").read_text(encoding="utf-8").splitlines()
            self.assertTrue(any('"quarantine_poison_pills"' in line for line in history_lines))


class TestHealthcheckReconcileAndCliIntegration(unittest.TestCase):
    def test_healthcheck_fails_and_alerts_on_poison_pill_read_only(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            home = build_fake_home(root)
            healthy_cli = write_fake_octopus_cli(root / "octo-good", status_ready=True)
            now = time.time()
            pill = _write_deferred_turn(home, HOME_IFACE, 288390, mtime=now - 30)
            _write_emitted_turn_error(home, HOME_IFACE, 288390, will_retry=False)

            alerts: list[str] = []
            guard = OctopusGuard(
                state_dir=root / "guard-state",
                octopus_bin=str(healthy_cli),
                unit_status_fn=lambda _: {"active": True, "main_pid": 42},
                alert_fn=lambda home, message, **kw: (alerts.append(message), {"sent": True})[1],
            )
            report = guard.healthcheck(home=home, fail_threshold=1)
            self.assertFalse(report["ok"])
            self.assertEqual(report["failed_gates"], ["provider_health"])
            self.assertTrue(report["gates"]["status"]["ok"])
            self.assertFalse(report["gates"]["provider_health"]["ok"])
            self.assertEqual(len(alerts), 1)
            self.assertIn("deferred_turn_poison_pill", alerts[0])
            # Strictly read-only: healthcheck must NEVER delete or move the poison pill!
            self.assertTrue(pill.is_file())

    def test_reconcile_includes_read_only_provider_diagnostics(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            home = build_fake_home(root)
            now = time.time()
            _write_deferred_turn(home, HOME_IFACE, 288390, mtime=now - 20)
            _write_emitted_turn_error(home, HOME_IFACE, 288390, will_retry=False)

            guard = OctopusGuard(state_dir=root / "guard-state")
            rec = guard.reconcile(no_alert=True, home=home)
            self.assertTrue(rec["ok"])
            self.assertIn("provider_health", rec)
            self.assertFalse(rec["provider_health"]["ok"])
            self.assertEqual(rec["provider_health"]["incidents"][0]["kind"], "deferred_turn_poison_pill")

    def test_cli_quarantine_poison_pills_dry_run_and_apply(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            home = build_fake_home(root)
            state_dir = root / "guard-state"
            now = time.time()
            pill = _write_deferred_turn(home, HOME_IFACE, 288390, mtime=now - 30)
            _write_emitted_turn_error(home, HOME_IFACE, 288390, will_retry=False)

            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = cli_main([
                    "quarantine-poison-pills",
                    "--home", str(home),
                    "--state-dir", str(state_dir),
                    "--json",
                ])
            self.assertEqual(rc, 0)
            dry_out = json.loads(buf.getvalue())
            self.assertTrue(dry_out["ok"])
            self.assertTrue(dry_out["dry_run"])
            self.assertEqual(len(dry_out["eligible"]), 1)
            self.assertTrue(pill.is_file())

            buf2 = io.StringIO()
            with redirect_stdout(buf2):
                rc2 = cli_main([
                    "quarantine-poison-pills",
                    "--home", str(home),
                    "--state-dir", str(state_dir),
                    "--apply",
                    "--json",
                ])
            self.assertEqual(rc2, 0)
            apply_out = json.loads(buf2.getvalue())
            self.assertTrue(apply_out["ok"])
            self.assertFalse(apply_out["dry_run"])
            self.assertEqual(len(apply_out["quarantined"]), 1)
            self.assertFalse(pill.exists())


if __name__ == "__main__":
    unittest.main()
