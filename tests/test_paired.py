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


class TestPairedCompatibility(unittest.TestCase):
    def test_wrapper_pins_and_matches_exact_systemd_command(self):
        from hashlib import sha256
        from octopus_guard.paired import verify_wrapper

        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            wrapper = base / "wrapper"
            live = base / "install"
            home = base / ".octopus"
            good = f'#!/bin/sh\nexec env HOME="{base}" "{live}/octopus" up --foreground\n'
            def prepare(body, sudo):
                wrapper.write_text(body)
                return {"path": str(wrapper), "sha256": sha256(wrapper.read_bytes()).hexdigest(),
                        "via_sudo": sudo}
            def command(exe, argv):
                return f"{{ path={exe} ; argv[]={argv} ; ignore_errors=no ; pid=0 ; }}"
            direct = command(wrapper, wrapper)
            sudo = command("/usr/bin/sudo", f"/usr/bin/sudo -n {wrapper}")
            pinned = prepare(good, True)
            verify_wrapper(pinned, live, home, sudo)
            verify_wrapper({**pinned, "via_sudo": False}, live, home, direct)
            explicit = base / "custom-home"
            verify_wrapper(prepare(f'exec "{live}/octopus" up --home "{explicit}"\n', False),
                           live, explicit, direct)
            pin = prepare(good, True)
            for text in (sudo.replace(" -n ", " "), sudo.replace(str(wrapper), str(wrapper) + "-other"),
                         sudo.replace("path=/usr/bin/sudo", "path=/bin/sudo"),
                         sudo + " ; " + direct):
                with self.subTest(command=text), self.assertRaisesRegex(GuardError, "ExecStart"):
                    verify_wrapper(pin, live, home, text)
            wrapper.write_text(good + "# modified\n")
            with self.assertRaisesRegex(GuardError, "SHA-256"):
                verify_wrapper(pin, live, home, sudo)
            for body in (good.replace("/octopus\"", "/octopus-other\""),
                         f"# {live}/octopus\nexec env HOME={base} /bin/true\n"):
                with self.subTest(body=body), self.assertRaisesRegex(GuardError, "target Octopus"):
                    verify_wrapper(prepare(body, True), live, home, sudo)
            with self.assertRaisesRegex(GuardError, "target Home"):
                verify_wrapper(prepare(good, True), live, explicit, sudo)
            with self.assertRaisesRegex(GuardError, "target Home"):
                verify_wrapper(prepare(good.replace(f'HOME="{base}"', f'HOME="{base}/other"'), True),
                               live, home, sudo)
            link = base / "link"
            link.symlink_to(wrapper)
            with self.assertRaisesRegex(GuardError, "non-symlink"):
                verify_wrapper({**prepare(good, True), "path": str(link)}, live, home, sudo)

    def test_skipped_exact_match_and_default_deny(self):
        from octopus_guard.paired import verify_skipped

        expected = [{"id": "other", "action": "repair"}, {"id": "chat", "action": "repair_with_client_restart"}]
        actual = [{**item, "error": ""} for item in reversed(expected)]
        p = {"packages": ["selected"], "expected_skipped": expected}
        verify_skipped(p, {"skipped": actual})
        verify_skipped({"packages": ["selected"]}, {"skipped": []})
        for bad in ([], actual[:1], actual + [{"id": "new", "action": "repair"}],
                    [{"id": "chat", "action": "repair"}, actual[1]], [*actual, actual[0]]):
            with self.subTest(skipped=bad), self.assertRaises(GuardError):
                verify_skipped(p, {"skipped": bad})
        for bad in ({"id": "other", "action": "review_local_changes"},
                    {"id": "selected", "action": "repair"}, {"id": "bad/name", "action": "repair"}):
            with self.subTest(expected=bad), self.assertRaises(GuardError):
                verify_skipped({"packages": ["selected"], "expected_skipped": [bad]}, {"skipped": [bad]})
        with self.assertRaises(GuardError):
            verify_skipped({"packages": ["selected"]}, {"skipped": actual})

    def test_ready_timeout_validation_and_wait_window(self):
        from unittest.mock import patch
        from octopus_guard.config import systemd_env
        from octopus_guard.paired import Paired

        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            for name in ("home", "install", "bundles"):
                (base / name).mkdir()
            p = {"home": str(base / "home"), "install": str(base / "install"),
                 "bundles": str(base / "bundles"), "a": "A", "b": "B",
                 "unit": "octopus-guard-test-option.service",
                 "unit_dir": str(Path(systemd_env()["XDG_RUNTIME_DIR"]) / "systemd/user"),
                 "packages": ["selected"], "scope": ["client/package-state/receipts/selected.json"],
                 "node": str(Path("/bin/true")), "package_status_sha256": "0" * 64,
                 "preflight_cmd": "true", "smoke_cmd": "true"}
            paired = Paired(base / "guard")
            self.assertEqual(paired.validate_plan(p)["ready_timeout"], 75)
            for limit in (30, 120, 300, 600, 900):
                self.assertEqual(paired.validate_plan({**p, "ready_timeout": limit})["ready_timeout"], limit)
            for bad in (29, 901, True, "120", 75.5, None):
                with self.subTest(value=bad), self.assertRaisesRegex(GuardError, "ready_timeout"):
                    paired.validate_plan({**p, "ready_timeout": bad})
            clock = [100]
            def fake_status(*args, **kwargs):
                if clock[0] == 100:
                    clock[0] = 180
                    return {"ok": False}
                return {"ok": True}
            checked = {"plan": paired.validate_plan({**p, "ready_timeout": 120}), "deadline": 250}
            with patch("octopus_guard.paired.time.time", side_effect=lambda: clock[0]), \
                 patch("octopus_guard.paired.time.sleep"), \
                 patch.object(paired, "unit_status", return_value={"ActiveState": "active"}), \
                 patch("octopus_guard.paired.check_status", side_effect=fake_status) as status:
                paired.wait_ready(checked, forward=True)
                self.assertEqual(status.call_count, 2)
                self.assertEqual(status.call_args.kwargs["extra_env"]["OCTOPUS_NODE"], checked["plan"]["node"])
                clock[0] = 100
                with self.assertRaisesRegex(GuardError, "readiness"):
                    paired.wait_ready({**checked, "deadline": 160}, forward=True)

    def test_node_path_propagated_to_real_gate_and_site_subprocesses(self):
        from unittest.mock import patch
        import os
        from octopus_guard.gates import run_verify
        from octopus_guard.paired import Paired, node_env

        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            home = build_fake_home(base)
            node = base / "nodes/node"
            node.parent.mkdir()
            node.write_text("#!/bin/sh\nprintf paired-node")
            node.chmod(0o700)
            launcher = base / "install/octopus"
            launcher.parent.mkdir()
            check = (f'test "$OCTOPUS_NODE" = "{node}" && '
                     f'test "$(command -v node)" = "{node}" && '
                     'test "$(node)" = paired-node')
            launcher.write_text("#!/bin/sh\n" + check + " || exit 91\n" +
                                'printf \'{"ok":true,"ready":true,"runtimeReady":true,'
                                '"clientReady":true,"interfaceFailures":[]}\'\n')
            launcher.chmod(0o700)
            p = {"node": str(node), "home": str(home), "install": str(launcher.parent),
                 "smoke_cmd": check}
            paired = Paired(base / "guard")
            with patch.dict(os.environ, {"PATH": "/usr/bin:/bin", "OCTOPUS_NODE": "/no-node"}, clear=True):
                result = run_verify(home, str(launcher), smoke_cmd=check, extra_env=node_env(p))
                self.assertTrue(result["ok"], result)
                self.assertTrue(all(g["ok"] for g in result["gates"].values()))
                paired.site_check(p, "smoke_cmd")

    def test_scoped_rollback_declarations_ignore_preserved_publication_artifacts(self):
        from hashlib import sha256
        from octopus_guard.paired import Paired
        from octopus_guard.snapshot import create_snapshot, restore_snapshot

        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            home = build_fake_home(base)
            scope = "registry/interface/world_operator_chat_home"
            pair = "pair-" + "1" * 20
            paired = Paired(base / "guard")
            paired.record_path(pair).parent.mkdir()
            snapshot = base / "snapshot"
            create_snapshot(home, snapshot, scopes=[scope], paired_owner=pair)
            manifest_sha = sha256((snapshot / "manifest.json").read_bytes()).hexdigest()
            declarative = home / scope / "octopus_os.json"
            original = declarative.read_bytes()
            declarative.write_text("{}")
            publication = home / scope / ".octopus-publication"
            publication.mkdir()
            (publication / "active.lock").touch()
            (publication / "note.json").write_text('{"runtime":true}')
            restore_snapshot(home, snapshot, scopes=[scope])
            self.assertEqual(declarative.read_bytes(), original)
            self.assertTrue((publication / "active.lock").exists())
            self.assertTrue((publication / "note.json").exists())
            journal = {"pair_id": pair, "plan": {"home": str(home), "scope": [scope]},
                       "declarative_manifest": manifest_sha}
            tx = {"snapshot_dir": str(snapshot)}
            paired.verify_a_declarations(journal, tx)
            declarative.write_text('{"unrelated":true}')
            with self.assertRaisesRegex(GuardError, "differ from A"):
                paired.verify_a_declarations(journal, tx)

    def test_preswap_requires_distribution_and_successful_cli_smoke(self):
        from unittest.mock import patch
        from octopus_guard.bundles import capture_bundle
        from octopus_guard.paired import Paired

        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            staged = base / "candidate"
            runtime = staged / "app/build/cli/runtime"
            for d in ("registry/interface", "local-packages/registry/interface",
                      "local-packages/packages", "local-packages/packs", "bin"):
                (runtime / d).mkdir(parents=True)
            for marker in ("registry/.octopus-source.json", "local-packages/registry/.octopus-source.json"):
                (runtime / marker).write_text("{}")
            index = staged / "app/cli/index.cjs"
            index.parent.mkdir()
            index.write_text("process.exit(3);")
            for executable in (staged / "octopus", runtime / "bin/octopus"):
                executable.touch()
                executable.chmod(0o700)
            capture_bundle(base / "bundles", "B", staged, ["app", "octopus"])
            manifest = read_json(base / "bundles/B/manifest.json")
            j = {"plan": {"node": "/fixture/node", "home": "/fixture/home"}, "deadline": 123}
            controller = Paired(base / "guard")
            with patch.object(controller, "manifest", return_value=manifest), \
                 patch.object(controller, "cmd", side_effect=GuardError("exit 3")) as cli:
                with self.assertRaisesRegex(GuardError, "staged CLI smoke failed"):
                    controller.check_staged_distribution(j, staged)
                self.assertEqual(cli.call_args.args[0], ["/fixture/node", index, "--version"])
                self.assertEqual(cli.call_args.kwargs["deadline"], 123)
                (runtime / "registry/interface").rmdir()
                cli.reset_mock()
                with self.assertRaisesRegex(ValueError, "directory inventory"):
                    controller.check_staged_distribution(j, staged)
                cli.assert_not_called()



def test_owner_package_review_remains_strict(tmp_path, monkeypatch):
    from octopus_guard.paired import Paired, fingerprint
    from octopus_guard.guard import GuardError
    import pytest
    runner = Paired(tmp_path / "state")
    monkeypatch.setattr(runner, "verify_scope_owners", lambda *args: None)
    pkg = "driver.system_room"
    review = dict(packages=[dict(id=pkg, action="repair", error="", expected={
        "reviewDigest": "a"*64, "receiptDigest": "b"*64, "sourceDigest": "c"*64})], baseline=[])
    def script(j, command, *args, **kw):
        if command == ("packages", "review"):
            return review
        assert command == ("packages", "sync") and "--dry-run" in args
        return dict(applied=False, repair=[pkg], skipped=[])
    monkeypatch.setattr(runner, "package_script", script)
    plan = {"packages": [pkg], "package_digest_mode": "review", "package_status_sha256": fingerprint(review)}
    assert runner.check_status_plan({"plan": plan}, tmp_path)[1] == "--only=" + pkg
    row = review["packages"][0]
    row["expected"]["reviewDigest"] = "d"*64
    with pytest.raises(GuardError, match="differs"):
        runner.check_status_plan({"plan": plan}, tmp_path)
    row["expected"] = {"installedDigest": "a"*64}
    with pytest.raises(GuardError, match="review contract"):
        runner.check_status_plan({"plan": plan}, tmp_path)
