import tempfile
import unittest
from datetime import timedelta
from pathlib import Path
from unittest.mock import patch

from octopus_guard.config import iso_utc, read_json, utc_now
from octopus_guard.guard import GuardError, OctopusGuard
from octopus_guard.snapshot import SnapshotError, restore_snapshot
from tests.helpers import build_fake_home


class ReconcileTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.home = build_fake_home(self.root)
        self.timer = {}
        self.arms = []
        self.alerts = []
        self.ready = True
        self.guard = OctopusGuard(
            state_dir=self.root / "guard",
            arm_timer_fn=self.arm,
            disarm_timer_fn=lambda _: {"disarmed": True},
            unit_status_fn=lambda unit: {"active": True, "main_pid": 42} if unit == "octopus.service" else self.timer,
            alert_fn=lambda **kw: self.alerts.append(kw["message"]) or {"sent": True},
            doctor_fn=lambda *a, **kw: {"ok": True},
            status_fn=lambda *a, **kw: {"ok": self.ready},
        )

    def arm(self, **kwargs):
        self.arms.append(kwargs["ttl"])
        self.timer = {"active": True, "sub_state": "waiting"}
        return {}

    def test_missing_timer_is_rearmed_at_remaining_ttl(self):
        now = utc_now()
        with patch("octopus_guard.guard.utc_now", return_value=now):
            tx = self.guard.begin(home=self.home, ttl=180, scopes=("host.json",))
        self.timer = {"active": False, "load_state": "not-found"}
        with patch("octopus_guard.guard.utc_now", return_value=now + timedelta(seconds=40)):
            self.assertEqual(self.guard.reconcile()["transactions"][0]["action"], "timer_rearmed")
            self.assertEqual(self.guard.reconcile()["transactions"][0]["action"], "timer_waiting")
        self.assertEqual(self.arms, [180, 140])
        self.assertTrue(read_json(self.guard.active_dir / f'{tx["tx_id"]}.json')["timer_armed"])
        self.assertEqual(self.alerts, [])

    def test_expired_after_reboot_restores_scope_and_preserves_runs(self):
        now = utc_now()
        with patch("octopus_guard.guard.utc_now", return_value=now):
            tx = self.guard.begin(home=self.home, ttl=180, scopes=("host.json", "state/runs"))
        snap = Path(tx["snapshot_dir"])
        self.assertFalse((snap / "data/interfaces").exists())
        with self.assertRaises(SnapshotError):
            restore_snapshot(self.home, snap, scopes=("registry",))
        host = self.home / "host.json"
        host.write_text('{"broken":true}')
        live = self.home / "state/runs/run_home.json"
        live.write_text('{"advanced":true}')
        self.timer = {"active": False}
        self.ready = False
        with patch("octopus_guard.guard.utc_now", return_value=now + timedelta(minutes=5)):
            # Check that an expired tx is reconciled before alert suppression.
            health = self.guard.healthcheck(home=self.home)
            self.assertEqual(health["active_transactions"], [])
            self.assertIn("reconcile", health["failed_gates"])
            self.assertEqual(self.guard.reconcile()["transactions"], [])
        self.assertEqual(read_json(host)["host"], "test-host")
        self.assertEqual(read_json(live), {"advanced": True})
        record = read_json(self.guard.completed_dir / f'{tx["tx_id"]}.json')
        self.assertTrue(record["rollback_applied"])
        self.assertFalse(record["post_rollback_healthy"])
        self.assertEqual(len(self.alerts), 1)
        self.assertIn("reconcile_expired", self.alerts[0])

    def test_failed_arming_does_not_leave_active_record(self):
        self.guard._arm_timer = lambda **kw: {}
        self.guard._unit_status = lambda _: {"active": False}
        with self.assertRaises(GuardError):
            self.guard.begin(home=self.home, scopes=("host.json",))
        self.assertEqual(list(self.guard.active_dir.glob("*.json")), [])


if __name__ == "__main__":
    unittest.main()
