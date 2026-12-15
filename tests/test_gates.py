"""Unit tests for verification gates including broken octopus_os.json detection."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from octopus_guard.gates import check_declarative_json, run_verify
from tests.helpers import build_fake_home, write_fake_octopus_cli


class TestGates(unittest.TestCase):
    def test_all_gates_pass(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            home = build_fake_home(root)
            fake_cli = write_fake_octopus_cli(root / "fake-octopus")
            report = run_verify(
                home=home,
                octopus_bin=str(fake_cli),
                smoke_cmd="test -f \"$OCTOPUS_HOME/host.json\"",
            )
            self.assertTrue(report["ok"])
            self.assertEqual(report["failed_gates"], [])
            self.assertTrue(report["gates"]["declarative_json"]["ok"])
            self.assertTrue(report["gates"]["doctor"]["ok"])
            self.assertTrue(report["gates"]["status"]["ok"])
            self.assertTrue(report["gates"]["packages"]["ok"])
            self.assertTrue(report["gates"]["smoke"]["ok"])

    def test_detects_corrupted_octopus_os_json(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            home = build_fake_home(root)
            fake_cli = write_fake_octopus_cli(root / "fake-octopus")

            os_json = home / "registry" / "interface" / "world_operator_chat_home" / "octopus_os.json"
            os_json.write_text("{corrupt: not valid json", encoding="utf-8")

            dj = check_declarative_json(home)
            self.assertFalse(dj["ok"])
            self.assertEqual(dj["error_count"], 1)
            self.assertIn("octopus_os.json", dj["errors"][0]["path"])

            report = run_verify(home=home, octopus_bin=str(fake_cli))
            self.assertFalse(report["ok"])
            self.assertIn("declarative_json", report["failed_gates"])
            self.assertIn("doctor", report["failed_gates"])

    def test_allow_package_drift_skips_packages_gate(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            home = build_fake_home(root)
            fake_cli = write_fake_octopus_cli(root / "fake-octopus", packages_ok=False)

            strict = run_verify(home=home, octopus_bin=str(fake_cli), allow_package_drift=False)
            self.assertFalse(strict["ok"])
            self.assertEqual(strict["failed_gates"], ["packages"])

            relaxed = run_verify(home=home, octopus_bin=str(fake_cli), allow_package_drift=True)
            self.assertTrue(relaxed["ok"])
            self.assertTrue(relaxed["gates"]["packages"].get("skipped"))

    def test_status_fails_on_interface_failures(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            home = build_fake_home(root)
            fake_cli = write_fake_octopus_cli(
                root / "fake-octopus",
                status_ready=True,
                interface_failures=[{"interface": "world_telegram", "error": "crash"}],
            )
            report = run_verify(home=home, octopus_bin=str(fake_cli))
            self.assertFalse(report["ok"])
            self.assertIn("status", report["failed_gates"])
            self.assertIn("interfaceFailures(1)", report["gates"]["status"]["reason"])

    def test_smoke_cmd_failure_fails_verify(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            home = build_fake_home(root)
            fake_cli = write_fake_octopus_cli(root / "fake-octopus")
            report = run_verify(home=home, octopus_bin=str(fake_cli), smoke_cmd="exit 7")
            self.assertFalse(report["ok"])
            self.assertEqual(report["failed_gates"], ["smoke"])
            self.assertEqual(report["gates"]["smoke"]["returncode"], 7)


if __name__ == "__main__":
    unittest.main()
