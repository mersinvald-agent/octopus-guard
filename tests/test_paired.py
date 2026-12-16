"""Paired guard ownership and commit-fence regression tests (no user service)."""
from pathlib import Path
import tempfile
import unittest
from datetime import timedelta

from octopus_guard.config import atomic_write_json, iso_utc, read_json, utc_now
from octopus_guard.guard import GuardError, OctopusGuard
from tests.helpers import build_fake_home, write_fake_octopus_cli


class TestPairedGuard(unittest.TestCase):
    def test_paired_owned_even_when_expired_cannot_be_reconciled_by_normal_guard(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            home = build_fake_home(base)
            g = OctopusGuard(state_dir=base / "guard", octopus_bin=str(write_fake_octopus_cli(base / "fake")))
            scope = "registry/interface/world_operator_chat_home"
            tx = g.begin(home=home, scopes=[scope], no_timer=True, no_restart=True, paired_owner="pair-test")
            manifest = read_json(Path(tx["snapshot_dir"]) / "manifest.json")
            self.assertEqual(manifest["paired_owner"], "pair-test")
            active = g.active_dir / (tx["tx_id"] + ".json")
            record = read_json(active)
            record["deadline_at"] = iso_utc(utc_now() - timedelta(seconds=10))
            atomic_write_json(active, record)
            p = home / scope / "octopus_os.json"
            p.write_text('{"new":true}')
            self.assertFalse(g.rollback(tx["tx_id"], force=True)["ok"])
            self.assertFalse(g.commit(tx["tx_id"])["ok"])
            self.assertEqual(g.reconcile(no_alert=True)["transactions"][0]["action"], "paired_watchdog_owned")
            self.assertEqual(p.read_text(), '{"new":true}')
            result = g.rollback(tx["tx_id"], paired_owner="pair-test", no_restart=True, no_alert=True)
            self.assertTrue(result["rollback_applied"])
            self.assertIsNone(result["post_rollback_healthy"])
            self.assertNotEqual(p.read_text(), '{"new":true}')

    def test_owner_cannot_commit_past_early_deadline_even_while_declarative_ttl_is_valid(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            home = build_fake_home(base)
            g = OctopusGuard(state_dir=base / "guard", octopus_bin=str(write_fake_octopus_cli(base / "fake")))
            tx = g.begin(home=home, ttl=300, scopes=["registry/interface/world_operator_chat_home"],
                         no_timer=True, no_restart=True, paired_owner="pair-test")
            result = g.commit(tx["tx_id"], paired_owner="pair-test", paired_deadline=0)
            self.assertFalse(result["ok"])
            self.assertEqual(result["status"], "expired")
            self.assertFalse(list(g.completed_dir.glob("*.json")))


    def test_paired_journal_fences_mutation_between_restore_and_start(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            home = build_fake_home(base)
            g = OctopusGuard(state_dir=base / "guard")
            journal = g.state_dir / "paired/pair-fixture/journal.json"
            atomic_write_json(journal, {"phase": "rollback_restored", "pair_id": "pair-fixture"})
            with self.assertRaises(GuardError):
                g.begin(home=home, no_timer=True)
            self.assertFalse(g.rollback("latest")["ok"])
            atomic_write_json(journal, {"phase": "rolled_back", "pair_id": "pair-fixture"})
            self.assertTrue(g.begin(home=home, no_timer=True)["ok"])
