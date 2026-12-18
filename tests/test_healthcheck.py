"""Unit tests for octopus-guard healthcheck consecutive failures, suppression, cooldown, and recovery."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from typing import Any

from octopus_guard.guard import OctopusGuard
from tests.helpers import build_fake_home, write_fake_octopus_cli


class TestHealthcheck(unittest.TestCase):
    def test_two_failures_alert_cooldown_and_recovery(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            home = build_fake_home(root)
            unhealthy_cli = write_fake_octopus_cli(root / "octo-bad", status_ready=False)
            healthy_cli = write_fake_octopus_cli(root / "octo-good", status_ready=True)
            alerts: list[str] = []

            def fake_alert(home: Path, message: str, **kwargs: Any) -> dict[str, Any]:
                alerts.append(message)
                return {"sent": True, "status_code": 200}

            guard_bad = OctopusGuard(
                state_dir=root / "guard-state",
                octopus_bin=str(unhealthy_cli),
                unit_status_fn=lambda _: {"active": True, "main_pid": 42},
                alert_fn=fake_alert,
            )

            # 1st failure: below threshold (2), no alert yet.
            r1 = guard_bad.healthcheck(home=home, alert_cooldown_sec=900)
            self.assertFalse(r1["ok"])
            self.assertEqual(r1["state"]["consecutive_failures"], 1)
            self.assertEqual(len(alerts), 0)

            # 2nd consecutive failure: sends alert with inspection command
            r2 = guard_bad.healthcheck(home=home, alert_cooldown_sec=900)
            self.assertFalse(r2["ok"])
            self.assertEqual(r2["state"]["consecutive_failures"], 2)
            self.assertTrue(r2["state"]["incident_active"])
            self.assertEqual(len(alerts), 1)
            self.assertIn("octopus-guard status", alerts[0])

            # 3rd failure inside 15-min cooldown: rate-limited!
            r3 = guard_bad.healthcheck(home=home, alert_cooldown_sec=900)
            self.assertFalse(r3["ok"])
            self.assertEqual(r3["state"]["consecutive_failures"], 3)
            self.assertEqual(r3["alert"]["skipped"], "rate_limited")
            self.assertEqual(len(alerts), 1)

            # Recovery: sends recovery alert and resets counter!
            guard_good = OctopusGuard(
                state_dir=root / "guard-state",
                octopus_bin=str(healthy_cli),
                unit_status_fn=lambda _: {"active": True, "main_pid": 42},
                alert_fn=fake_alert,
            )
            r4 = guard_good.healthcheck(home=home)
            self.assertTrue(r4["ok"])
            self.assertEqual(r4["state"]["consecutive_failures"], 0)
            self.assertFalse(r4["state"]["incident_active"])
            self.assertEqual(len(alerts), 2)
            self.assertIn("RECOVERED", alerts[1])

    def test_healthcheck_suppresses_alert_during_active_transaction(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            home = build_fake_home(root)
            unhealthy_cli = write_fake_octopus_cli(root / "octo-bad", status_ready=False)
            alerts: list[str] = []

            guard = OctopusGuard(
                state_dir=root / "guard-state",
                octopus_bin=str(unhealthy_cli),
                unit_status_fn=lambda _: {"active": True, "main_pid": 42},
                alert_fn=lambda home, message, **kw: (alerts.append(message), {"sent": True})[1],
            )
            guard.begin(ttl=60, reason="in-flight change", home=home, no_timer=True)

            guard.healthcheck(home=home)
            r2 = guard.healthcheck(home=home)
            self.assertFalse(r2["ok"])
            self.assertEqual(len(alerts), 0)
            self.assertTrue(str(r2["alert"]["skipped"]).startswith("active_transaction:"))
    def test_status_gate_timeout_and_reason_reach_alert(self):
        from unittest.mock import Mock
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            status = Mock(return_value={"ok": False, "reason": "exit_code=124; timeout after 90s"})
            alert = Mock(return_value={"sent": True})
            guard = OctopusGuard(state_dir=root / "guard-state",
                                 unit_status_fn=lambda _: {"active": True, "main_pid": 42},
                                 alert_fn=alert)
            guard._status = status
            result = guard.healthcheck(home=build_fake_home(root), fail_threshold=1)
            self.assertFalse(result["ok"])
            self.assertEqual(status.call_args.kwargs["timeout"], 90)
            self.assertIn("timeout after 90s", alert.call_args.kwargs["message"])
            self.assertEqual(alert.call_args.kwargs["source"], "healthcheck")
            self.assertEqual(alert.call_args.kwargs["alert_type"], "incident")


if __name__ == "__main__":
    unittest.main()
