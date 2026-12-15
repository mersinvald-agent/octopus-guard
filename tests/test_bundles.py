import tempfile
import unittest
from pathlib import Path

from octopus_guard.bundles import capture_bundle, stage_bundle, verify_bundle


class BundleTest(unittest.TestCase):
    def test_snapshot_stage_and_tamper(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            binroot = root / "bin"
            binroot.mkdir()
            live = binroot / "octopus"
            live.write_bytes(b"A")
            live.chmod(0o755)
            (binroot / "life").write_bytes(b"driver")
            bundles = root / "bundles"
            self.assertEqual(capture_bundle(bundles, "version-A", root, ["bin"])["files"], 2)
            with self.assertRaises(ValueError):
                capture_bundle(bundles, "version-A", root, ["bin"])
            live.write_bytes(b"B")
            stage = root / "staging"
            self.assertTrue(stage_bundle(bundles, "version-A", stage)["ok"])
            self.assertEqual((stage / "files/bin/octopus").read_bytes(), b"A")
            self.assertEqual(live.read_bytes(), b"B")
            snap = bundles / "version-A/files/bin/octopus"
            snap.write_bytes(b"C")
            with self.assertRaises(ValueError):
                verify_bundle(bundles, "version-A")
            snap.unlink()
            with self.assertRaises(ValueError):
                verify_bundle(bundles, "version-A")

    def test_no_secret_files_or_symlinks(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            secret = root / "environment.json"
            secret.write_bytes(b"no")
            (root / "link").symlink_to(secret)
            for path in ("environment.json", "link", "../etc"):
                with self.assertRaises(ValueError):
                    capture_bundle(root / "bundles", "never", root, [path])
