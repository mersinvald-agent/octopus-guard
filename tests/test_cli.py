"""Subprocess CLI integration tests for bin/octopus-guard."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from tests.helpers import build_fake_home, write_fake_octopus_cli

REPO_ROOT = Path(__file__).resolve().parent.parent
BIN_PATH = REPO_ROOT / "bin" / "octopus-guard"


class TestCLI(unittest.TestCase):
    def _run_cli(self, *args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, str(BIN_PATH), *args],
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )

    def test_cli_begin_verify_commit_status_and_rollback(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            home = build_fake_home(root)
            state_dir = root / "state"
            fake_cli = write_fake_octopus_cli(root / "fake-octopus")

            # begin
            p_begin = self._run_cli(
                "begin",
                "--ttl",
                "60",
                "--reason",
                "cli test",
                "--home",
                str(home),
                "--state-dir",
                str(state_dir),
                "--octopus-bin",
                str(fake_cli),
                "--no-timer",
                "--json",
            )
            self.assertEqual(p_begin.returncode, 0, p_begin.stderr)
            tx_id = json.loads(p_begin.stdout)["tx_id"]

            # verify
            p_verify = self._run_cli(
                "verify",
                "--home",
                str(home),
                "--state-dir",
                str(state_dir),
                "--octopus-bin",
                str(fake_cli),
                "--json",
            )
            self.assertEqual(p_verify.returncode, 0, p_verify.stderr)
            self.assertTrue(json.loads(p_verify.stdout)["ok"])

            # commit
            p_commit = self._run_cli(
                "commit",
                tx_id,
                "--state-dir",
                str(state_dir),
                "--octopus-bin",
                str(fake_cli),
                "--json",
            )
            self.assertEqual(p_commit.returncode, 0, p_commit.stderr)
            self.assertEqual(json.loads(p_commit.stdout)["status"], "committed")

            # idempotent rollback on committed tx exits 0 with noop=True
            p_rb_noop = self._run_cli(
                "rollback",
                tx_id,
                "--reason",
                "ttl_expired",
                "--state-dir",
                str(state_dir),
                "--octopus-bin",
                str(fake_cli),
                "--no-restart",
                "--no-alert",
                "--json",
            )
            self.assertEqual(p_rb_noop.returncode, 0, p_rb_noop.stderr)
            self.assertTrue(json.loads(p_rb_noop.stdout)["noop"])

            # Model an active service without depending on the CI runner's user manager.
            fake_systemctl = root / "systemctl"
            fake_systemctl.write_text("#!/bin/sh\nprintf 'ActiveState=active\\nMainPID=42\\n'\n")
            fake_systemctl.chmod(0o755)
            with patch.dict(os.environ, {"PATH": f"{root}:{os.environ.get('PATH', '')}"}):
                p_hc = self._run_cli(
                    "healthcheck",
                    "--home",
                    str(home),
                    "--state-dir",
                    str(state_dir),
                    "--octopus-bin",
                    str(fake_cli),
                    "--no-alert",
                    "--json",
                )
            self.assertEqual(p_hc.returncode, 0, p_hc.stderr)
            self.assertTrue(json.loads(p_hc.stdout)["ok"])


if __name__ == "__main__":
    unittest.main()
