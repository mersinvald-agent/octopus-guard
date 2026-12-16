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

    def test_v2_roundtrip_checks_empty_directories_and_modes(self):
        import json
        import shutil
        import stat

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src, bundles = root / "src", root / "bundles"
            registry = src / "app/build/cli/runtime/registry"
            cats = ("artifact", "interface", "mark", "tool", "verifier", "worker_environment_kind")
            for name in cats:
                path = registry / name
                path.mkdir(parents=True)
                path.chmod(0o751)
            (src / "octopus").write_text("launcher")
            capture_bundle(bundles, "A", src, ["octopus", "app/build/cli/runtime/registry"])
            doc = json.loads((bundles / "A/manifest.json").read_text())
            self.assertEqual(doc["schema_version"], 2)
            self.assertEqual(doc["dirs"]["app/build/cli/runtime/registry/interface"], 0o751)
            self.assertIn("app/build", doc["dirs"])
            shutil.rmtree(src)
            stage_bundle(bundles, "A", root / "staged")
            for name in cats:
                got = root / "staged/files/app/build/cli/runtime/registry" / name
                self.assertEqual(list(got.iterdir()), [])
                self.assertEqual(stat.S_IMODE(got.stat().st_mode), 0o751)

            saved = bundles / "A/files/app/build/cli/runtime/registry/interface"
            saved.chmod(0o755)
            with self.assertRaisesRegex(ValueError, "directory mode"):
                verify_bundle(bundles, "A")
            saved.rmdir()
            with self.assertRaisesRegex(ValueError, "directory inventory"):
                stage_bundle(bundles, "A", root / "bad-stage")
            self.assertFalse((root / "bad-stage").exists())
            saved.mkdir(mode=0o751)
            saved.chmod(0o751)
            extra = saved.with_name("unexpected-empty")
            extra.mkdir()
            with self.assertRaisesRegex(ValueError, "directory inventory"):
                verify_bundle(bundles, "A")

    def test_v1_file_only_manifest_remains_readable(self):
        import hashlib
        import json
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            archive = root / "legacy"
            (archive / "files").mkdir(parents=True)
            data = archive / "files/marker"
            data.write_bytes(b"A")
            data.chmod(0o640)
            (archive / "manifest.json").write_text(json.dumps({
                "schema_version": 1, "tag": "legacy",
                "files": {"marker": {"size": 1, "mode": 0o640, "sha256": hashlib.sha256(b"A").hexdigest()}},
            }))
            self.assertTrue(verify_bundle(root, "legacy")["ok"])
            self.assertTrue(stage_bundle(root, "legacy", root / "staged")["ok"])

    def test_capture_empty_include(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "empty").mkdir()
            result = capture_bundle(root / "bundles", "empty", root, ["empty"])
            self.assertEqual((result["files"], result["dirs"]), (0, 1))
            stage_bundle(root / "bundles", "empty", root / "staged")
            self.assertTrue((root / "staged/files/empty").is_dir())
