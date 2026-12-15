"""Unit tests for declarative snapshot creation, deduplication, rotation, and atomic restore."""

from __future__ import annotations

import json
import os
import socket
import tempfile
import unittest
from pathlib import Path

from octopus_guard.snapshot import (
    SnapshotError,
    create_snapshot,
    restore_snapshot,
    rotate_snapshots,
)
from tests.helpers import build_fake_home, file_mode


class TestSnapshotAndRestore(unittest.TestCase):
    def test_snapshot_excludes_ledger_and_runtime_and_preserves_env_0600(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            home = build_fake_home(root)
            # Add a real UNIX domain socket inside state/runtime-instance to verify sockets don't crash snapshot.
            sock_path = home / "state" / "runtime-instance" / "control.sock"
            srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            try:
                srv.bind(str(sock_path))
                snap_dir = root / "snap1"
                manifest = create_snapshot(home, snap_dir, tx_id="tx-1", reason="test")
            finally:
                srv.close()

            entries = manifest["entries"]
            self.assertIn("host.json", entries)
            self.assertIn("registry/interface/world_operator_chat_home/octopus_os.json", entries)
            self.assertIn("state/runs/run_home.json", entries)
            self.assertIn("client/package-state/receipts/pkg.json", entries)
            self.assertIn("interfaces/world_telegram/environment.json", entries)
            self.assertIn("interfaces/world_provider_custom/environment.json", entries)

            # Must NEVER snapshot ledger, app-server-control, logs, runtime-instance, locks, or non-env interface state.
            for rel in entries:
                self.assertFalse(rel.startswith("ledger"), f"ledger leaked into snapshot: {rel}")
                self.assertFalse(rel.startswith("app-server-control"), rel)
                self.assertFalse(rel.startswith("client/logs"), rel)
                self.assertFalse(rel.startswith("state/runtime-instance"), rel)
                self.assertFalse(rel.endswith(".lock"), rel)
                self.assertFalse(rel.endswith(".sock"), rel)
                self.assertNotEqual(rel, "interfaces/world_telegram/cursor.state")

            # Verify 0600 permissions inside snapshot for environment.json.
            self.assertEqual(file_mode(snap_dir / "data" / "interfaces" / "world_telegram" / "environment.json"), 0o600)

    def test_restore_reverts_broken_files_prunes_extras_keeps_ledger_and_restores_0600(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            home = build_fake_home(root)
            snap_dir = root / "snap1"
            create_snapshot(home, snap_dir, tx_id="tx-1")

            # Mutate declarative files, add broken interface, weaken environment.json perms, and append to ledger.
            os_json = home / "registry" / "interface" / "world_operator_chat_home" / "octopus_os.json"
            original_os_json = os_json.read_text(encoding="utf-8")
            os_json.write_text("{BROKEN JSON!!!", encoding="utf-8")

            broken_iface = home / "registry" / "interface" / "broken_new_iface"
            broken_iface.mkdir(parents=True)
            (broken_iface / "interface.json").write_text("{bad", encoding="utf-8")

            extra_env_dir = home / "interfaces" / "injected_iface"
            extra_env_dir.mkdir(parents=True)
            (extra_env_dir / "environment.json").write_text("{}", encoding="utf-8")
            (extra_env_dir / "runtime_data.txt").write_text("keep-me", encoding="utf-8")

            tg_env = home / "interfaces" / "world_telegram" / "environment.json"
            original_tg_env = tg_env.read_text(encoding="utf-8")
            tg_env.write_text('{"corrupted": true}\n', encoding="utf-8")
            os.chmod(tg_env, 0o644)  # Weakened permissions!

            # Append to ledger & runtime logs AFTER snapshot — rollback must NOT revert these!
            ledger_file = home / "ledger" / "movements.jsonl"
            ledger_file.write_text('{"seq": 1}\n{"seq": 2, "must_survive": true}\n', encoding="utf-8")
            (home / "ledger" / "proof_2.bin").write_bytes(b"PROOF2")
            (home / "client" / "logs" / "runtime.log").write_text("live log line 1\nline 2\n", encoding="utf-8")
            (home / "interfaces" / "world_telegram" / "cursor.state").write_text("seq=99\n", encoding="utf-8")
            (home / "state" / "runtime-instance" / "state.json").write_text('{"pid": 54321}\n', encoding="utf-8")

            stats = restore_snapshot(home, snap_dir)
            self.assertGreaterEqual(stats["restored_files"], 2)
            self.assertGreaterEqual(stats["removed_files"], 2)
            self.assertGreaterEqual(stats["removed_dirs"], 1)

            # Declarative files restored cleanly.
            self.assertEqual(os_json.read_text(encoding="utf-8"), original_os_json)
            self.assertFalse(broken_iface.exists())
            self.assertFalse((extra_env_dir / "environment.json").exists())
            # Non-env file in interfaces/ must NOT be deleted.
            self.assertTrue((extra_env_dir / "runtime_data.txt").is_file())

            # environment.json restored AND strictly 0600!
            self.assertEqual(tg_env.read_text(encoding="utf-8"), original_tg_env)
            self.assertEqual(file_mode(tg_env), 0o600)

            # Ledger, runtime logs, cursor.state, and runtime-instance MUST be untouched!
            self.assertIn("must_survive", ledger_file.read_text(encoding="utf-8"))
            self.assertEqual((home / "ledger" / "proof_2.bin").read_bytes(), b"PROOF2")
            self.assertIn("line 2", (home / "client" / "logs" / "runtime.log").read_text(encoding="utf-8"))
            self.assertEqual((home / "interfaces" / "world_telegram" / "cursor.state").read_text(encoding="utf-8"), "seq=99\n")
            self.assertIn("54321", (home / "state" / "runtime-instance" / "state.json").read_text(encoding="utf-8"))

    def test_cross_snapshot_hardlink_dedup_isolates_live_files(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            home = build_fake_home(root)
            snap1 = root / "snap1"
            snap2 = root / "snap2"
            m1 = create_snapshot(home, snap1, tx_id="tx-1")
            m2 = create_snapshot(home, snap2, prev_snapshot_dir=snap1, tx_id="tx-2")

            self.assertEqual(m1["stats"]["hardlinked"], 0)
            self.assertGreaterEqual(m2["stats"]["hardlinked"], 1)

            rel = "registry/interface/world_provider_codex/blob.bin"
            live_blob = home / rel
            s1_blob = snap1 / "data" / rel
            s2_blob = snap2 / "data" / rel
            # snap1 and snap2 share inode, while live blob has a distinct inode.
            self.assertEqual(os.lstat(s1_blob).st_ino, os.lstat(s2_blob).st_ino)
            self.assertNotEqual(os.lstat(live_blob).st_ino, os.lstat(s1_blob).st_ino)

            # In-place mutation of live blob must NOT affect either snapshot.
            with live_blob.open("r+b") as f:
                f.write(b"CORRUPTED!")
            self.assertTrue(s1_blob.read_bytes().startswith(b"BINARYDATA"))
            self.assertTrue(s2_blob.read_bytes().startswith(b"BINARYDATA"))

    def test_live_records_need_exact_scope_or_include_flag(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            home = build_fake_home(root)
            runs = home / "state/runs"
            deleted = runs / "deleted.json"
            deleted.write_text('{"before":true}')
            snap = root / "snap"
            create_snapshot(home, snap)
            live = runs / "run_home.json"
            original = live.read_bytes()
            live.write_text('{"epoch":2}')
            deleted.unlink()
            added = runs / "added.json"
            added.write_text("{}")
            (home / "host.json").write_text('{"new":true}')
            result = restore_snapshot(home, snap, scopes=("./state//runs/",))
            self.assertEqual(result["skipped_live_runs"], [
                "state/runs/added.json", "state/runs/deleted.json", "state/runs/run_home.json",
            ])
            self.assertEqual(live.read_text(), '{"epoch":2}')
            self.assertTrue(added.exists())
            self.assertFalse(deleted.exists())
            restore_snapshot(home, snap, scopes=("state/runs/run_home.json",))
            self.assertEqual(live.read_bytes(), original)
            restore_snapshot(home, snap, scopes=("state/runs",), include_live_runs=True)
            self.assertFalse(added.exists())
            self.assertEqual(deleted.read_text(), '{"before":true}')
            self.assertEqual((home / "host.json").read_text(), '{"new":true}')

    def test_scope_delete_restore_unchanged_and_traversal(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            home = build_fake_home(root)
            snap = root / "snap"
            create_snapshot(home, snap)
            os_json = home / "registry/interface/world_operator_chat_home/octopus_os.json"
            scope = os_json.relative_to(home).as_posix()
            inode = os_json.stat().st_ino
            restore_snapshot(home, snap, scopes=(scope,))
            self.assertEqual(os_json.stat().st_ino, inode)
            os_json.unlink()
            extra = os_json.with_name("new.json")
            extra.write_text("{}")
            restore_snapshot(home, snap, scopes=(scope, extra.relative_to(home).as_posix()))
            self.assertTrue(os_json.is_file())
            self.assertFalse(extra.exists())
            sentinel = home / "ledger/sentinel"
            sentinel.write_text("keep")
            alias = home / "registry/alias"
            alias.symlink_to(sentinel.parent, target_is_directory=True)
            for scope in ("state/../ledger", "/state", "ledger", "registry/alias/sentinel",
                          "state/runtime-instance/subdirectory", "."):
                with self.subTest(scope=scope), self.assertRaises(SnapshotError):
                    restore_snapshot(home, snap, scopes=(scope,))
            self.assertEqual(sentinel.read_text(), "keep")

    def test_rotation_keeps_max_and_protects_active_and_lkg(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            home = build_fake_home(root)
            snaps_dir = root / "snapshots"
            snaps_dir.mkdir()
            for i in range(25):
                tx_id = f"tx-20261215T00{i:02d}00Z-abcdef"
                create_snapshot(home, snaps_dir / tx_id, tx_id=tx_id)
                # Ensure deterministic created_at order.
                mpath = snaps_dir / tx_id / "manifest.json"
                m = json.loads(mpath.read_text(encoding="utf-8"))
                m["created_at"] = f"2026-12-15T00:{i:02d}:00Z"
                mpath.write_text(json.dumps(m), encoding="utf-8")

            oldest_lkg = "tx-20261215T000000Z-abcdef"
            removed = rotate_snapshots(snaps_dir, max_keep=20, protected_tx_ids={oldest_lkg})
            self.assertEqual(len(removed), 5)
            self.assertTrue((snaps_dir / oldest_lkg).is_dir())
            self.assertNotIn(oldest_lkg, removed)

    def test_restore_rejects_disallowed_manifest_path(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            home = build_fake_home(root)
            snap_dir = root / "bad_snap"
            create_snapshot(home, snap_dir, tx_id="tx-bad")
            mpath = snap_dir / "manifest.json"
            m = json.loads(mpath.read_text(encoding="utf-8"))
            m["entries"]["ledger/evil.jsonl"] = {"type": "file", "size": 1, "mode": 0o600, "sha256": "00"}
            mpath.write_text(json.dumps(m), encoding="utf-8")
            with self.assertRaises(SnapshotError):
                restore_snapshot(home, snap_dir)


if __name__ == "__main__":
    unittest.main()
