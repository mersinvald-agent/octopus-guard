"""Unit tests for transactional OctopusGuard lifecycle, fcntl.flock commit-vs-rollback race, and postmortem capture."""

from __future__ import annotations

import json
import tempfile
import threading
import time
import unittest
from pathlib import Path
from typing import Any

from octopus_guard.guard import GuardError, OctopusGuard
from tests.helpers import build_fake_home, write_fake_octopus_cli


class TestOctopusGuard(unittest.TestCase):
    def _make_guard(
        self,
        root: Path,
        fake_cli: Path,
        armed: list[dict[str, Any]],
        disarmed: list[str],
        alerts: list[str],
        restarts: list[Path],
        verify_delay: float = 0.0,
    ) -> OctopusGuard:
        from octopus_guard.gates import run_verify as real_verify

        def arm_fn(**kwargs: Any) -> dict[str, Any]:
            armed.append(kwargs)
            unit = f"octopus-guard-rollback-{kwargs['tx_id']}.timer"
            return {"timer_unit": unit, "ttl": kwargs["ttl"]}

        def disarm_fn(timer_unit: str) -> dict[str, Any]:
            disarmed.append(timer_unit)
            return {"timer_unit": timer_unit, "disarmed": True}

        def alert_fn(home: Path, message: str, **kwargs: Any) -> dict[str, Any]:
            alerts.append(message)
            return {"sent": True, "status_code": 200}

        def restart_fn(home: Path, **kwargs: Any) -> dict[str, Any]:
            restarts.append(home)
            return {"restarted": True, "ready": True, "elapsed_sec": 0.1}

        def verify_fn(**kwargs: Any) -> dict[str, Any]:
            if verify_delay > 0:
                time.sleep(verify_delay)
            return real_verify(**kwargs)

        return OctopusGuard(
            state_dir=root / "guard-state",
            octopus_bin=str(fake_cli),
            guard_bin=root / "octopus-guard",
            arm_timer_fn=arm_fn,
            disarm_timer_fn=disarm_fn,
            restart_fn=restart_fn,
            alert_fn=alert_fn,
            unit_status_fn=lambda u: {"unit": u, "active": True, "active_state": "active", "sub_state": "waiting"},
            healthcheck_timer_status_fn=lambda: {"unit": "octopus-healthcheck.timer", "active": True, "active_state": "active", "sub_state": "waiting"},
            verify_fn=verify_fn,
        )

    def test_new_scoped_registry_directories_with_publication_locks_are_pruned(self) -> None:
        for scoped in (True, False):
            with self.subTest(scoped=scoped), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                home = build_fake_home(root)
                guard = self._make_guard(root, write_fake_octopus_cli(root / "fake-octopus"),
                                         [], [], [], [])
                targets = ("registry/interface/new_iface", "registry/tool/new_tool",
                           "registry/artifact/new_artifact")
                keep = []
                for kind in ("interface", "tool", "artifact"):
                    lock = home / f"registry/{kind}/.octopus-publication/anchor.lock"
                    lock.parent.mkdir(parents=True)
                    lock.write_bytes(b"before")
                    keep.append(lock)
                tx = guard.begin(home=home, scopes=targets if scoped else (),
                                 no_alert=True)["tx_id"]
                for lock in keep:
                    lock.write_bytes(b"live")
                    lock.with_name("new.lock").touch()
                for target, kind in zip(targets, ("interface", "tool", "artifact")):
                    path = home / target
                    locks = path / ".octopus-publication"
                    locks.mkdir(parents=True)
                    (path / (kind + ".json")).write_text("{}")
                    (locks / "abc.lock").touch()
                    (locks / "alias").symlink_to(home / "ledger", target_is_directory=True)
                logs = home / "ledger" / "movements.jsonl"
                before = logs.read_bytes()
                rb = guard.rollback(tx, reason="reconcile_expired", no_restart=True)
                self.assertTrue(rb["post_rollback_healthy"], rb)
                self.assertGreaterEqual(rb["restore"]["removed_dirs"], 3)
                for target in targets:
                    self.assertFalse((home / target).exists())
                for lock in keep:
                    self.assertEqual(lock.read_bytes(), b"live")
                    self.assertTrue(lock.with_name("new.lock").exists())
                self.assertEqual(logs.read_bytes(), before)

    def test_ttl_rollback_preserves_new_live_run_state_and_postmortem(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            home = build_fake_home(root)
            guard = self._make_guard(root, write_fake_octopus_cli(root / "fake-octopus"),
                                     [], [], [], [])
            tx = guard.begin(home=home, no_alert=True)["tx_id"]
            run = home / "state/runs/run_home.json"
            run.write_text('{"next_epoch":2}')
            other = home / "registry/added.json"
            other.write_text("{}")
            result = guard.rollback(tx, reason="ttl_expired", no_restart=True)
            self.assertTrue(result["ok"], result)
            self.assertEqual(result["restore"]["skipped_live_runs"], ["state/runs/run_home.json"])
            self.assertEqual(run.read_text(), '{"next_epoch":2}')
            self.assertFalse(other.exists())
            failed = guard.failed_dir / tx
            self.assertEqual((failed / "data/state/runs/run_home.json").read_text(), run.read_text())
            self.assertTrue((failed / "data/registry/added.json").exists())
            self.assertFalse((failed / "data/ledger").exists())
            env = failed / "data/interfaces/world_telegram/environment.json"
            self.assertEqual(env.stat().st_mode & 0o777, 0o600)
            completed = json.loads(guard._completed_tx_path(tx).read_text())
            self.assertEqual(completed["skipped_live_runs"], ["state/runs/run_home.json"])

    def test_begin_verify_commit_marks_lkg_and_disarms_timer(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            home = build_fake_home(root)
            fake_cli = write_fake_octopus_cli(root / "fake-octopus")
            armed: list[dict[str, Any]] = []
            disarmed: list[str] = []
            alerts: list[str] = []
            restarts: list[Path] = []
            guard = self._make_guard(root, fake_cli, armed, disarmed, alerts, restarts)

            b = guard.begin(ttl=90, reason="safe edit", home=home)
            tx_id = b["tx_id"]
            self.assertTrue(b["ok"])
            self.assertEqual(len(armed), 1)
            self.assertTrue((guard.active_dir / f"{tx_id}.json").is_file())

            c = guard.commit(tx_id)
            self.assertTrue(c["ok"])
            self.assertEqual(c["status"], "committed")
            self.assertFalse((guard.active_dir / f"{tx_id}.json").exists())
            self.assertEqual(len(disarmed), 1)
            self.assertEqual(alerts, [])

            st = guard.status()
            self.assertEqual(st["last_known_good"]["tx_id"], tx_id)
            self.assertEqual(st["active_transactions"], [])

            # Audit log records begin and commit.
            events = [json.loads(line)["event"] for line in guard.history_path.read_text().splitlines()]
            self.assertEqual(events, ["begin", "commit"])

    def test_commit_failure_leaves_timer_armed_unless_auto_rollback(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            home = build_fake_home(root)
            fake_cli = write_fake_octopus_cli(root / "fake-octopus")
            armed: list[dict[str, Any]] = []
            disarmed: list[str] = []
            alerts: list[str] = []
            restarts: list[Path] = []
            guard = self._make_guard(root, fake_cli, armed, disarmed, alerts, restarts)

            tx_id = guard.begin(ttl=60, reason="break os json", home=home)["tx_id"]
            os_json = home / "registry" / "interface" / "world_operator_chat_home" / "octopus_os.json"
            original = os_json.read_text(encoding="utf-8")
            os_json.write_text("{invalid json!", encoding="utf-8")

            # Without --auto-rollback-on-fail: fails, timer NOT disarmed.
            c1 = guard.commit(tx_id)
            self.assertFalse(c1["ok"])
            self.assertEqual(c1["status"], "active")
            self.assertEqual(disarmed, [])
            self.assertTrue((guard.active_dir / f"{tx_id}.json").is_file())

            # With --auto-rollback-on-fail: rolls back immediately, captures failed/<tx_id>/, alerts.
            c2 = guard.commit(tx_id, auto_rollback_on_fail=True)
            self.assertFalse(c2["ok"])
            self.assertEqual(c2["status"], "rolled_back")
            self.assertTrue(c2["rollback"]["ok"])
            self.assertEqual(os_json.read_text(encoding="utf-8"), original)
            self.assertTrue((guard.failed_dir / tx_id / "manifest.json").is_file())
            self.assertEqual(len(disarmed), 1)
            self.assertEqual(len(alerts), 1)
            self.assertIn("ROLLBACK", alerts[0])

    def test_race_commit_vs_timer_rollback_is_serialized_and_idempotent(self) -> None:
        """Simulate commit (slow verify) racing against timer-fired rollback on the exact same tx_id."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            home = build_fake_home(root)
            fake_cli = write_fake_octopus_cli(root / "fake-octopus")
            armed: list[dict[str, Any]] = []
            disarmed: list[str] = []
            alerts: list[str] = []
            restarts: list[Path] = []
            guard_commit = self._make_guard(root, fake_cli, armed, disarmed, alerts, restarts, verify_delay=0.35)
            guard_timer = self._make_guard(root, fake_cli, armed, disarmed, alerts, restarts, verify_delay=0.0)

            tx_id = guard_commit.begin(ttl=10, reason="race test", home=home)["tx_id"]

            # Make a valid edit that should survive because commit starts first and passes verify.
            host_json = home / "host.json"
            host_json.write_text(json.dumps({"host": "updated-valid", "schema_version": 1}) + "\n", encoding="utf-8")

            commit_res: dict[str, Any] = {}
            rb_res: dict[str, Any] = {}

            def run_commit() -> None:
                commit_res.update(guard_commit.commit(tx_id))

            def run_timer_rollback() -> None:
                time.sleep(0.08)  # Fire right in the middle of commit's verify()!
                rb_res.update(guard_timer.rollback(tx_id, reason="ttl_expired"))

            t1 = threading.Thread(target=run_commit)
            t2 = threading.Thread(target=run_timer_rollback)
            t1.start()
            t2.start()
            t1.join(timeout=10)
            t2.join(timeout=10)

            self.assertTrue(commit_res.get("ok"), commit_res)
            self.assertEqual(commit_res.get("status"), "committed")

            # Timer rollback must exit ok=True with noop=True (already_committed), without reverting host.json or alerting!
            self.assertTrue(rb_res.get("ok"), rb_res)
            self.assertTrue(rb_res.get("noop"), rb_res)
            self.assertEqual(rb_res.get("status"), "already_committed")
            self.assertIn("updated-valid", host_json.read_text(encoding="utf-8"))
            self.assertEqual(alerts, [])

    def test_rollback_latest_uses_last_known_good_when_no_active_tx(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            home = build_fake_home(root)
            fake_cli = write_fake_octopus_cli(root / "fake-octopus")
            guard = self._make_guard(root, fake_cli, [], [], [], [])

            tx_id = guard.begin(ttl=60, reason="baseline", home=home)["tx_id"]
            self.assertTrue(guard.commit(tx_id)["ok"])

            # Later break host.json outside any transaction.
            (home / "host.json").write_text("{BROKEN", encoding="utf-8")
            rb = guard.rollback("latest", reason="operator_emergency", no_alert=True)
            self.assertTrue(rb["ok"])
            self.assertEqual(rb["tx_id"], tx_id)
            self.assertEqual(json.loads((home / "host.json").read_text())["host"], "test-host")

    def test_begin_cleans_active_record_if_timer_arm_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            home = build_fake_home(root)
            fake_cli = write_fake_octopus_cli(root / "fake-octopus")

            def broken_arm(**kwargs: Any) -> dict[str, Any]:
                raise RuntimeError("dbus unavailable")

            guard = OctopusGuard(
                state_dir=root / "guard-state",
                octopus_bin=str(fake_cli),
                arm_timer_fn=broken_arm,
            )
            with self.assertRaises(GuardError):
                guard.begin(ttl=60, reason="fail arm", home=home)
            self.assertEqual(list(guard.active_dir.glob("*.json")), [])


if __name__ == "__main__":
    unittest.main()
