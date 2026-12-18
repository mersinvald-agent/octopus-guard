"""Unit tests for pure-Python BLAKE3 and offline writer_anchors in paired-rollout."""

from __future__ import annotations

import hashlib
import json
import os
import stat
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from octopus_guard import paired as paired_mod
from octopus_guard.blake3 import blake3_digest, blake3_hex
from octopus_guard.bundles import capture_bundle
from octopus_guard.config import read_json, systemd_env
from octopus_guard.guard import GuardError
from octopus_guard.paired import (
    WRITER_ANCHOR_BIN,
    Paired,
    fingerprint,
    read_writer_anchor_seal,
    validate_writer_anchors,
    writer_anchor_seal_key,
    writer_anchor_seal_path,
)

# Real golden vectors captured from Octopus P4.12 cutover rehearsal
# (rehearsal_summary.json & crates/octopus-interface-transport/src/life_ownership.rs)
P412_INTERFACE = "world_provider_antigravity_home_fc786ba547b88b23f64c8c4f"
P412_RUN_ID = "run_operator_chat_home_fc786ba547b88b23f64c8c4f"
P412_SEAL_KEY = "64260467426728656793a97e29e4c072932ae621e3a83c9acbacfaf1ae065f2b"
P412_FRONTIER_ROW0 = (
    b"life-frontier-v1:"
    b"64260467426728656793a97e29e4c072932ae621e3a83c9acbacfaf1ae065f2b:"
    b"0::c924975c0333b15ec00cbaff2dcf57553ca2f6c36597080a9a7a55a4de35c299"
)
P412_FRONTIER_ROW0_HASH = "50b0cdd10952f2402981c298b4093f13751adff8d36f6be8ad4eaea0a315fbfb"
P412_FRONTIER_ROW1 = (
    b"life-frontier-v1:"
    b"64260467426728656793a97e29e4c072932ae621e3a83c9acbacfaf1ae065f2b:"
    b"1:50b0cdd10952f2402981c298b4093f13751adff8d36f6be8ad4eaea0a315fbfb:"
    b"2f11ae44b2180503257669625e14bd80389adc7ee9c08bc3671058222f76fbf2"
)
P412_FRONTIER_ROW1_HASH = "ebffe3fe1e61dea2c84ea85c6a8624d737a9beaee9aff0f9e130f5fafb8e3ec4"


def _put(path: Path, text: str, mode: int = 0o600) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    path.chmod(mode)
    return path


class TestBlake3AndSealDerivation(unittest.TestCase):
    def test_official_and_p412_golden_vectors(self):
        # Empty input official BLAKE3 vector
        self.assertEqual(
            blake3_hex(b""),
            "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262",
        )
        # Official BLAKE3 3-byte input [0, 1, 2]
        self.assertEqual(
            blake3_hex(bytes([0, 1, 2])),
            "e1be4d7a8ab5560aa4199eea339849ba8e293d55ca0a81006726d184519e647f",
        )
        # Multi-chunk BLAKE3 vector (2049 bytes = 2 full 1024B chunks + 1B, verified against Rust blake3)
        self.assertEqual(
            blake3_hex(b"x" * 2049),
            "7c63a0a25704495bb522664a06967e8c857c12d066316c181871b90bf6a72b6d",
        )
        # Real P4.12 cutover rehearsal golden vectors
        self.assertEqual(writer_anchor_seal_key(P412_INTERFACE), P412_SEAL_KEY)
        self.assertEqual(blake3_hex(P412_FRONTIER_ROW0), P412_FRONTIER_ROW0_HASH)
        self.assertEqual(blake3_hex(P412_FRONTIER_ROW1), P412_FRONTIER_ROW1_HASH)
        self.assertEqual(len(blake3_digest(P412_INTERFACE.encode("utf-8"))), 32)

    def test_seal_path_and_reader_validation(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "home"
            seal = writer_anchor_seal_path(home, P412_INTERFACE)
            self.assertEqual(
                seal,
                home / "interfaces" / ".life-ownership" / f"{P412_SEAL_KEY}.seal",
            )
            self.assertIsNone(read_writer_anchor_seal(home, P412_INTERFACE))

            digest = "a" * 32 + "B" * 32
            seal.parent.mkdir(parents=True, exist_ok=True)
            seal.write_bytes(digest.encode("ascii"))
            self.assertEqual(read_writer_anchor_seal(home, P412_INTERFACE), digest)

            # Trailing newline makes it 65 bytes -> rejected
            seal.write_bytes((digest + "\n").encode("ascii"))
            with self.assertRaisesRegex(GuardError, "64 hex bytes"):
                read_writer_anchor_seal(home, P412_INTERFACE)

            # Non-hex 64 bytes -> rejected
            seal.write_bytes(b"g" * 64)
            with self.assertRaisesRegex(GuardError, "64-hex"):
                read_writer_anchor_seal(home, P412_INTERFACE)

            # Symlinked seal -> rejected
            real_target = home / "real.seal"
            real_target.write_bytes(digest.encode("ascii"))
            seal.unlink()
            seal.symlink_to(real_target)
            with self.assertRaisesRegex(GuardError, "symlink"):
                read_writer_anchor_seal(home, P412_INTERFACE)

            # Symlinked .life-ownership directory -> rejected
            seal.unlink()
            seal.parent.rmdir()
            other_dir = home / "other-ownership"
            other_dir.mkdir()
            seal.parent.symlink_to(other_dir)
            with self.assertRaisesRegex(GuardError, "symlink"):
                read_writer_anchor_seal(home, P412_INTERFACE)


class TestWriterAnchorsPreflight(unittest.TestCase):
    def _base_plan(self, base: Path) -> dict:
        for name in ("home", "install", "bundles"):
            (base / name).mkdir(exist_ok=True)
        return {
            "home": str(base / "home"),
            "install": str(base / "install"),
            "bundles": str(base / "bundles"),
            "a": "A",
            "b": "B",
            "unit": "octopus-guard-test-anchor.service",
            "unit_dir": str(Path(systemd_env()["XDG_RUNTIME_DIR"]) / "systemd/user"),
            "packages": ["selected"],
            "scope": ["client/package-state/receipts/selected.json"],
            "node": str(Path("/bin/true")),
            "package_status_sha256": "0" * 64,
            "preflight_cmd": "true",
            "smoke_cmd": "true",
        }

    def test_validate_writer_anchors_schema_and_ttl(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            paired = Paired(base / "guard")
            plan = self._base_plan(base)

            # Omitted -> normalized to empty list
            checked = paired.validate_plan(plan)
            self.assertEqual(checked["writer_anchors"], [])

            # Explicit valid entry with default timeout and ttl=3600
            checked = paired.validate_plan({
                **plan,
                "ttl": 3600,
                "writer_anchors": [{"interface": P412_INTERFACE, "run_id": P412_RUN_ID}],
            })
            self.assertEqual(checked["ttl"], 3600)
            self.assertEqual(
                checked["writer_anchors"],
                [{"interface": P412_INTERFACE, "run_id": P412_RUN_ID, "timeout_seconds": 600}],
            )

            # Custom bounds 30 and 1800 accepted
            for t in (30, 1800):
                checked = paired.validate_plan({
                    **plan,
                    "writer_anchors": [
                        {"interface": P412_INTERFACE, "run_id": P412_RUN_ID, "timeout_seconds": t}
                    ],
                })
                self.assertEqual(checked["writer_anchors"][0]["timeout_seconds"], t)

            # Invalid top-level values
            for bad in (None, {}, "iface", 123):
                with self.subTest(bad=bad), self.assertRaisesRegex(GuardError, "writer_anchors"):
                    paired.validate_plan({**plan, "writer_anchors": bad})

            # Invalid entries: missing fields, extra fields, unsafe IDs, bad timeouts
            invalid_entries = [
                [{"interface": P412_INTERFACE}],
                [{"run_id": P412_RUN_ID}],
                [{"interface": P412_INTERFACE, "run_id": P412_RUN_ID, "extra": 1}],
                [{"interface": "", "run_id": P412_RUN_ID}],
                [{"interface": "../escape", "run_id": P412_RUN_ID}],
                [{"interface": "a/b", "run_id": P412_RUN_ID}],
                [{"interface": "a b", "run_id": P412_RUN_ID}],
                [{"interface": "a.b", "run_id": P412_RUN_ID}],
                [{"interface": P412_INTERFACE, "run_id": "run/bad"}],
                [{"interface": P412_INTERFACE, "run_id": "run .. bad"}],
                [{"interface": P412_INTERFACE, "run_id": P412_RUN_ID, "timeout_seconds": 29}],
                [{"interface": P412_INTERFACE, "run_id": P412_RUN_ID, "timeout_seconds": 1801}],
                [{"interface": P412_INTERFACE, "run_id": P412_RUN_ID, "timeout_seconds": True}],
                [{"interface": P412_INTERFACE, "run_id": P412_RUN_ID, "timeout_seconds": "600"}],
                [{"interface": P412_INTERFACE, "run_id": P412_RUN_ID, "timeout_seconds": 60.5}],
                # Duplicate interface
                [
                    {"interface": P412_INTERFACE, "run_id": P412_RUN_ID},
                    {"interface": P412_INTERFACE, "run_id": "other_run_id"},
                ],
            ]
            for bad in invalid_entries:
                with self.subTest(entries=bad), self.assertRaises(GuardError):
                    validate_writer_anchors(bad)

    def test_check_staged_distribution_requires_executable_writer_anchor(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            staged = base / "candidate"
            runtime = staged / "app/build/cli/runtime"
            for d in (
                "registry/interface",
                "local-packages/registry/interface",
                "local-packages/packages",
                "local-packages/packs",
                "bin",
            ):
                (runtime / d).mkdir(parents=True)
            for marker in (
                "registry/.octopus-source.json",
                "local-packages/registry/.octopus-source.json",
            ):
                (runtime / marker).write_text("{}")
            index = staged / "app/cli/index.cjs"
            index.parent.mkdir(parents=True)
            index.write_text("// ok\n")
            for exe in (staged / "octopus", runtime / "bin/octopus"):
                exe.write_text("#!/bin/sh\nexit 0\n")
                exe.chmod(0o755)

            capture_bundle(base / "bundles", "B_no_anchor", staged, ["app", "octopus"])
            manifest_no_anchor = read_json(base / "bundles/B_no_anchor/manifest.json")
            controller = Paired(base / "guard")

            # Without writer_anchors -> passes
            j_empty = {
                "plan": {"node": "/fixture/node", "home": "/fixture/home", "writer_anchors": []},
                "deadline": int(time.time()) + 300,
            }
            with patch.object(controller, "manifest", return_value=manifest_no_anchor), \
                 patch.object(controller, "cmd", return_value="ok"):
                controller.check_staged_distribution(j_empty, staged)

            # With writer_anchors and missing binary -> fails closed before CLI smoke
            j_anchors = {
                "plan": {
                    "node": "/fixture/node",
                    "home": "/fixture/home",
                    "writer_anchors": [
                        {"interface": P412_INTERFACE, "run_id": P412_RUN_ID, "timeout_seconds": 600}
                    ],
                },
                "deadline": int(time.time()) + 300,
            }
            with patch.object(controller, "manifest", return_value=manifest_no_anchor), \
                 patch.object(controller, "cmd", return_value="ok") as cli:
                with self.assertRaisesRegex(GuardError, "octopus-writer-anchor"):
                    controller.check_staged_distribution(j_anchors, staged)
                cli.assert_not_called()

            # Present but non-executable -> fails closed
            anchor_bin = staged / WRITER_ANCHOR_BIN
            anchor_bin.write_text("#!/bin/sh\nexit 0\n")
            anchor_bin.chmod(0o644)
            capture_bundle(base / "bundles", "B_nonexec", staged, ["app", "octopus"])
            manifest_nonexec = read_json(base / "bundles/B_nonexec/manifest.json")
            with patch.object(controller, "manifest", return_value=manifest_nonexec), \
                 patch.object(controller, "cmd", return_value="ok") as cli:
                with self.assertRaisesRegex(GuardError, "not runnable"):
                    controller.check_staged_distribution(j_anchors, staged)
                cli.assert_not_called()

            # Present and executable -> passes
            anchor_bin.chmod(0o755)
            capture_bundle(base / "bundles", "B_ok", staged, ["app", "octopus"])
            manifest_ok = read_json(base / "bundles/B_ok/manifest.json")
            with patch.object(controller, "manifest", return_value=manifest_ok), \
                 patch.object(controller, "cmd", return_value="ok") as cli:
                controller.check_staged_distribution(j_anchors, staged)
                cli.assert_called_once()

    def test_writer_anchors_preflight_checks_interface_dir_and_existing_seal(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            home = base / "home"
            home.mkdir()
            controller = Paired(base / "guard")
            j = {
                "plan": {
                    "home": str(home),
                    "writer_anchors": [
                        {"interface": P412_INTERFACE, "run_id": P412_RUN_ID, "timeout_seconds": 600}
                    ],
                }
            }
            # Missing interfaces dir -> fail
            with self.assertRaisesRegex(GuardError, "interfaces directory"):
                controller.check_writer_anchors_preflight(j)

            (home / "interfaces").mkdir()
            # Missing interface dir -> fail
            with self.assertRaisesRegex(GuardError, "interface directory missing"):
                controller.check_writer_anchors_preflight(j)

            (home / "interfaces" / P412_INTERFACE).mkdir()
            # No seal yet -> ok
            controller.check_writer_anchors_preflight(j)

            # Corrupt seal -> fail before stopping service
            seal = writer_anchor_seal_path(home, P412_INTERFACE)
            seal.parent.mkdir(parents=True, exist_ok=True)
            seal.write_bytes(b"corrupt")
            with self.assertRaisesRegex(GuardError, "64 hex bytes"):
                controller.check_writer_anchors_preflight(j)

            # Valid seal -> ok
            seal.write_bytes(b"a" * 64)
            controller.check_writer_anchors_preflight(j)


FAKE_OCTOPUS = """#!/bin/sh
if [ "$1" = "status" ]; then
  printf '{"ready":true,"runtimeReady":true,"clientReady":true,"interfaceFailures":[]}\\n'
elif [ "$1" = "packages" ]; then
  printf '{"ok":true,"issues":[],"packageDrift":[]}\\n'
else
  printf '{"ok":true}\\n'
fi
"""

FAKE_WRITER_ANCHOR_PY = f"""#!{sys.executable}
import json, os, pathlib, sys, time

argv = sys.argv[1:]
mode = os.environ.get("FAKE_ANCHOR_MODE", "ok")
log_path = os.environ.get("FAKE_ANCHOR_LOG")
if log_path:
    with open(log_path, "a", encoding="utf-8") as fh:
        fh.write(json.dumps({{"argv": argv, "gen": (pathlib.Path(__file__).resolve().parents[5] / "generation").read_text()}}) + "\\n")

if mode == "fail":
    sys.stderr.write("line1\\nanchor lock error: simulated failure\\n")
    sys.exit(42)
if mode == "sleep":
    time.sleep(10)
    sys.exit(0)

action = argv[0]
home = pathlib.Path(argv[1])
iface = argv[2]
run_id = argv[3]
prev = argv[4] if len(argv) > 4 else None

# Compute seal filename using pure-Python BLAKE3 from the test repo
sys.path.insert(0, os.environ["FAKE_ANCHOR_REPO"])
from octopus_guard.paired import writer_anchor_seal_path

seal = writer_anchor_seal_path(home, iface)
seal.parent.mkdir(parents=True, exist_ok=True)

if mode == "no_seal":
    print("1" * 64)
    sys.exit(0)

if mode == "mismatch":
    seal.write_bytes(b"2" * 64)
    print("3" * 64)
    sys.exit(0)

if action == "issue":
    digest = "a" * 64
elif action == "rotate":
    assert prev is not None and len(prev) == 64, f"bad prev: {{prev!r}}"
    digest = prev if mode == "idempotent" else "b" * 64
else:
    sys.stderr.write(f"unknown action: {{action}}\\n")
    sys.exit(2)

# Write proof + seal + frontier artifacts (matching real octopus-writer-anchor layout)
(home / "interfaces" / iface / f"writer-history-{{digest}}.proof").write_text("proof\\n")
seal.write_bytes(digest.encode("ascii"))
os.chmod(seal, 0o600)
print(digest)
"""


class TestWriterAnchorsRolloutFlow(unittest.TestCase):
    """End-to-end Paired.rollout() tests with mocked systemd and real bundles/scripts."""

    def _run_rollout(
        self,
        *,
        include_anchor_in_b: bool = True,
        writer_anchors: list | None = None,
        initial_seal: str | None = None,
        anchor_mode: str = "ok",
        ttl: int = 300,
    ):
        with tempfile.TemporaryDirectory(prefix="octopus-wa-test-") as tmp:
            root = Path(tmp).resolve()
            home = root / "home"
            install = root / "install"
            source_b = root / "source-b"
            bundles = root / "bundles"
            state = root / "guard"
            anchor_log = root / "anchor-calls.jsonl"
            repo_root = str(Path(__file__).resolve().parents[1])

            # Build minimal Home
            pkg = "fixture_pkg"
            decl = home / "registry/interface/fixture/interface.json"
            _put(decl, '{"generation":"A"}')
            receipt = home / f"client/package-state/receipts/{pkg}.json"
            _put(
                receipt,
                json.dumps({
                    "package_id": pkg,
                    "members": [{"registry_kind": "interface", "owner": "fixture"}],
                    "generation": "A",
                }),
            )
            (home / "interfaces" / P412_INTERFACE).mkdir(parents=True)
            if initial_seal is not None:
                seal = writer_anchor_seal_path(home, P412_INTERFACE)
                seal.parent.mkdir(parents=True, exist_ok=True)
                seal.write_bytes(initial_seal.encode("ascii"))

            # Build A and B distributions
            for gen, target in (("A", install), ("B", source_b)):
                _put(target / "octopus", FAKE_OCTOPUS, 0o755)
                _put(target / "generation", gen)
                rt = target / "app/build/cli/runtime"
                _put(rt / "registry/.octopus-source.json", "{}")
                _put(rt / "local-packages/registry/.octopus-source.json", "{}")
                _put(rt / "bin/octopus", "#!/bin/sh\nexit 0\n", 0o755)
                for rel in (
                    "registry/interface",
                    "local-packages/registry/interface",
                    "local-packages/packages",
                    "local-packages/packs",
                ):
                    (rt / rel).mkdir(parents=True, exist_ok=True)
                _put(target / "app/cli/index.cjs", "// cli\n")
                _put(target / "app/scripts/safe-self-update.cjs", f"// helper {gen}\n")
                _put(target / "app/electron/localPackages.cjs", f"// owner {gen}\n")
                _put(target / "app/electron/packageStorage.cjs", f"// pub {gen}\n")
                if gen == "B" and include_anchor_in_b:
                    _put(target / WRITER_ANCHOR_BIN, FAKE_WRITER_ANCHOR_PY, 0o755)

            capture_bundle(bundles, "A", install, ["octopus", "generation", "app"])
            capture_bundle(bundles, "B", source_b, ["octopus", "generation", "app"])

            fake_node = _put(root / "fake-node", "#!/bin/sh\nexit 0\n", 0o755)
            status_doc = {
                "baseline": [{"id": "base", "state": "current"}],
                "packages": [{"id": pkg, "action": "repair"}],
            }

            unit = "octopus-guard-test-wa.service"
            unit_dir = Path(systemd_env()["XDG_RUNTIME_DIR"]) / "systemd/user"
            plan = {
                "home": str(home),
                "install": str(install),
                "unit": unit,
                "unit_dir": str(unit_dir),
                "bundles": str(bundles),
                "a": "A",
                "b": "B",
                "node": str(fake_node),
                "scope": [
                    "registry/interface/fixture",
                    f"client/package-state/receipts/{pkg}.json",
                ],
                "packages": [pkg],
                "package_status_sha256": fingerprint(status_doc),
                "preflight_cmd": "true",
                "smoke_cmd": "true",
                "ttl": ttl,
            }
            if writer_anchors is not None:
                plan["writer_anchors"] = writer_anchors

            paired = Paired(state)
            events: list[str] = []
            svc_state = {"active": True, "pid": 4242}
            drop_dir = root / "fake-units"
            drop_dir.mkdir()

            def fake_paths(j):
                name = f"octopus-guard-{j['pair_id']}"
                return (
                    drop_dir / f"{name}.service",
                    drop_dir / f"{name}.timer",
                    drop_dir / f"{unit}.d/50-octopus-paired.conf",
                    paired.record_path(j["pair_id"]).parent / "stop-fence",
                )

            def fake_arm(j):
                _, _, drop, marker = fake_paths(j)
                drop.parent.mkdir(parents=True, exist_ok=True)
                drop.write_text(paired.drop_text(marker))
                events.append("arm")

            def fake_disarm(j):
                _, _, drop, marker = fake_paths(j)
                drop.unlink(missing_ok=True)
                marker.unlink(missing_ok=True)
                events.append("disarm")

            def fake_ctl(*args, **kw):
                events.append("ctl:" + " ".join(args[:2]))
                if args[0] == "show" and "--value" in args:
                    return f"path={install}/octopus up --home {home}\n"
                if args[0] == "show":
                    if svc_state["active"]:
                        return f"ActiveState=active\nSubState=running\nMainPID={svc_state['pid']}\nResult=success\n"
                    return "ActiveState=inactive\nSubState=dead\nMainPID=0\nResult=success\n"
                if args[0] == "stop":
                    svc_state["active"] = False
                    svc_state["pid"] = 0
                    return ""
                if args[0] == "start":
                    svc_state["active"] = True
                    svc_state["pid"] = 4343
                    return ""
                if args[0] == "reset-failed":
                    return ""
                return ""

            def fake_package_script(j, action, *args, install=None, forward=False):
                if action == ("packages", "status"):
                    return status_doc
                if action == ("packages", "sync") and "--dry-run" in args:
                    return {"applied": False, "repair": [pkg], "skipped": []}
                if action == ("packages", "sync"):
                    assert not svc_state["active"], "sync must run while stopped"
                    decl.write_text('{"generation":"B"}')
                    receipt.write_text(
                        json.dumps({
                            "package_id": pkg,
                            "members": [{"registry_kind": "interface", "owner": "fixture"}],
                            "generation": "B",
                        })
                    )
                    events.append("sync")
                    return {"applied": True, "results": [{"id": pkg, "repaired": True}], "skipped": []}
                if action == ("swap",) and "--dry-run" in args:
                    return {"applied": False}
                if action == ("swap",):
                    assert not svc_state["active"], "swap must run while stopped"
                    live_path = Path(j["plan"]["install"])
                    staging = live_path.with_name(live_path.name + ".staging")
                    prev = live_path.with_name(live_path.name + ".prev")
                    live_path.rename(prev)
                    staging.rename(live_path)
                    events.append("swap")
                    return {"applied": True}
                if action == ("rollback",):
                    live_path = Path(j["plan"]["install"])
                    prev = live_path.with_name(live_path.name + ".prev")
                    failed = live_path.with_name(live_path.name + ".failed")
                    live_path.rename(failed)
                    prev.rename(live_path)
                    events.append("swap_rollback")
                    return {"applied": True}
                raise AssertionError(f"unexpected package_script call: {action} {args}")

            real_run_anchor = paired._run_writer_anchor_cmd

            def wrapped_run_anchor(argv, *, timeout, deadline=None, extra_env=None):
                events.append(f"anchor:{argv[1]}:active={svc_state['active']}")
                env = dict(extra_env or {})
                env.update({
                    "FAKE_ANCHOR_MODE": anchor_mode,
                    "FAKE_ANCHOR_LOG": str(anchor_log),
                    "FAKE_ANCHOR_REPO": repo_root,
                })
                return real_run_anchor(argv, timeout=timeout, deadline=deadline, extra_env=env)

            def fake_verify(**kw):
                return {"ok": True, "failed_gates": [], "gates": {}}

            with patch.object(paired, "paths", side_effect=fake_paths), \
                 patch.object(paired, "arm", side_effect=fake_arm), \
                 patch.object(paired, "disarm", side_effect=fake_disarm), \
                 patch.object(paired, "ctl", side_effect=fake_ctl), \
                 patch.object(paired, "verify_scope_owners", return_value=None), \
                 patch.object(paired, "package_script", side_effect=fake_package_script), \
                 patch.object(paired, "_run_writer_anchor_cmd", side_effect=wrapped_run_anchor), \
                 patch("octopus_guard.paired.run_verify", side_effect=fake_verify), \
                 patch("octopus_guard.paired.check_status", return_value={"ok": True}), \
                 patch.object(paired, "cmd", return_value="fixture 0.1.2"):
                result = paired.rollout(plan)

            calls = (
                [json.loads(line) for line in anchor_log.read_text().splitlines() if line.strip()]
                if anchor_log.exists()
                else []
            )
            final_gen = (install / "generation").read_text()
            final_decl_gen = json.loads(decl.read_text())["generation"]
            final_seal = read_writer_anchor_seal(home, P412_INTERFACE)
            proof_files = sorted(p.name for p in (home / "interfaces" / P412_INTERFACE).glob("writer-history-*.proof"))
            return {
                "result": result,
                "events": events,
                "calls": calls,
                "final_gen": final_gen,
                "final_decl_gen": final_decl_gen,
                "final_seal": final_seal,
                "proof_files": proof_files,
                "svc_active": svc_state["active"],
            }

    def test_issue_path_runs_offline_after_swap_and_sync_before_start(self):
        out = self._run_rollout(
            writer_anchors=[{"interface": P412_INTERFACE, "run_id": P412_RUN_ID}],
            initial_seal=None,
            anchor_mode="ok",
        )
        res = out["result"]
        self.assertEqual(res["phase"], "committed", res)
        self.assertEqual(out["final_gen"], "B")
        self.assertEqual(out["final_decl_gen"], "B")
        self.assertEqual(out["final_seal"], "a" * 64)
        self.assertEqual(out["proof_files"], [f"writer-history-{'a' * 64}.proof"])
        self.assertTrue(out["svc_active"])

        # Verify exact CLI invocation and ordering: stop -> swap -> sync -> anchor(stopped) -> start
        self.assertEqual(len(out["calls"]), 1)
        self.assertEqual(out["calls"][0]["gen"], "B")
        self.assertEqual(out["calls"][0]["argv"][0], "issue")
        self.assertEqual(out["calls"][0]["argv"][2], P412_INTERFACE)
        self.assertEqual(out["calls"][0]["argv"][3], P412_RUN_ID)
        self.assertEqual(len(out["calls"][0]["argv"]), 4)

        events = out["events"]
        self.assertIn("anchor:issue:active=False", events)
        self.assertLess(events.index("ctl:stop " + res["plan"]["unit"]), events.index("anchor:issue:active=False"))
        self.assertLess(events.index("swap"), events.index("anchor:issue:active=False"))
        self.assertLess(events.index("sync"), events.index("anchor:issue:active=False"))
        self.assertLess(events.index("anchor:issue:active=False"), events.index("ctl:start " + res["plan"]["unit"]))

        phases = [row["phase"] for row in res["history"]]
        self.assertIn("anchoring", phases)
        self.assertIn("anchored", phases)
        self.assertLess(phases.index("synced"), phases.index("anchoring"))
        self.assertLess(phases.index("anchored"), phases.index("started"))

        anchors = res["writer_anchors_results"]
        self.assertEqual(len(anchors), 1)
        self.assertEqual(anchors[0]["interface"], P412_INTERFACE)
        self.assertEqual(anchors[0]["run_id"], P412_RUN_ID)
        self.assertEqual(anchors[0]["action"], "issue")
        self.assertIsNone(anchors[0]["prev_digest"])
        self.assertEqual(anchors[0]["new_digest"], "a" * 64)
        self.assertIsInstance(anchors[0]["elapsed_ms"], int)
        self.assertGreaterEqual(anchors[0]["elapsed_ms"], 0)
        self.assertTrue(anchors[0]["ok"])
        self.assertNotIn("stderr_tail", anchors[0])

    def test_rotate_path_passes_previous_digest(self):
        prev = "1" * 64
        out = self._run_rollout(
            writer_anchors=[{"interface": P412_INTERFACE, "run_id": P412_RUN_ID, "timeout_seconds": 120}],
            initial_seal=prev,
            anchor_mode="ok",
        )
        res = out["result"]
        self.assertEqual(res["phase"], "committed", res)
        self.assertEqual(out["final_seal"], "b" * 64)
        self.assertEqual(len(out["calls"]), 1)
        self.assertEqual(out["calls"][0]["argv"][0], "rotate")
        self.assertEqual(out["calls"][0]["argv"][2], P412_INTERFACE)
        self.assertEqual(out["calls"][0]["argv"][3], P412_RUN_ID)
        self.assertEqual(out["calls"][0]["argv"][4], prev)

        entry = res["writer_anchors_results"][0]
        self.assertEqual(entry["action"], "rotate")
        self.assertEqual(entry["prev_digest"], prev)
        self.assertEqual(entry["new_digest"], "b" * 64)
        self.assertTrue(entry["ok"])

    def test_rotate_idempotent_same_digest_succeeds(self):
        prev = "c" * 64
        out = self._run_rollout(
            writer_anchors=[{"interface": P412_INTERFACE, "run_id": P412_RUN_ID}],
            initial_seal=prev,
            anchor_mode="idempotent",
        )
        res = out["result"]
        self.assertEqual(res["phase"], "committed", res)
        entry = res["writer_anchors_results"][0]
        self.assertEqual(entry["action"], "rotate")
        self.assertEqual(entry["prev_digest"], prev)
        self.assertEqual(entry["new_digest"], prev)
        self.assertTrue(entry["ok"])

    def test_writer_anchor_error_triggers_paired_rollback(self):
        prev = "d" * 64
        out = self._run_rollout(
            writer_anchors=[{"interface": P412_INTERFACE, "run_id": P412_RUN_ID}],
            initial_seal=prev,
            anchor_mode="fail",
        )
        res = out["result"]
        self.assertFalse(res["ok"])
        self.assertEqual(res["phase"], "rolled_back", res)
        self.assertTrue(res["rollback_applied"])
        self.assertTrue(res["service_healthy"])
        self.assertEqual(res["rollback_from"], "anchoring")
        self.assertIn("exit 42", res["forward_error"])

        # Binary and declarations rolled back cleanly to A; existing seal preserved
        self.assertEqual(out["final_gen"], "A")
        self.assertEqual(out["final_decl_gen"], "A")
        self.assertEqual(out["final_seal"], prev)
        self.assertTrue(out["svc_active"])
        self.assertIn("ctl:reset-failed " + res["plan"]["unit"], out["events"])

        entry = res["writer_anchors_results"][0]
        self.assertFalse(entry["ok"])
        self.assertEqual(entry["action"], "rotate")
        self.assertEqual(entry["prev_digest"], prev)
        self.assertIsNone(entry["new_digest"])
        self.assertIn("simulated failure", entry["stderr_tail"])

    def test_writer_anchor_timeout_triggers_paired_rollback(self):
        with patch.object(paired_mod, "WRITER_ANCHOR_MIN_TIMEOUT", 1):
            out = self._run_rollout(
                writer_anchors=[{"interface": P412_INTERFACE, "run_id": P412_RUN_ID, "timeout_seconds": 1}],
                initial_seal=None,
                anchor_mode="sleep",
            )
        res = out["result"]
        self.assertFalse(res["ok"])
        self.assertEqual(res["phase"], "rolled_back", res)
        self.assertTrue(res["rollback_applied"])
        self.assertTrue(res["service_healthy"])
        self.assertIn("timed out", res["forward_error"])
        self.assertEqual(out["final_gen"], "A")
        self.assertEqual(out["final_decl_gen"], "A")

        entry = res["writer_anchors_results"][0]
        self.assertFalse(entry["ok"])
        self.assertEqual(entry["action"], "issue")
        self.assertIsNone(entry["new_digest"])
        self.assertIn("timeout", entry["stderr_tail"])

    def test_writer_anchor_missing_seal_or_digest_mismatch_triggers_rollback(self):
        for mode, expected_err in (
            ("no_seal", "did not write seal"),
            ("mismatch", "stdout digest mismatch"),
        ):
            with self.subTest(mode=mode):
                out = self._run_rollout(
                    writer_anchors=[{"interface": P412_INTERFACE, "run_id": P412_RUN_ID}],
                    initial_seal=None,
                    anchor_mode=mode,
                )
                res = out["result"]
                self.assertFalse(res["ok"])
                self.assertEqual(res["phase"], "rolled_back", res)
                self.assertTrue(res["rollback_applied"])
                self.assertIn(expected_err, res["forward_error"])
                self.assertEqual(out["final_gen"], "A")
                self.assertEqual(out["final_decl_gen"], "A")
                self.assertFalse(res["writer_anchors_results"][0]["ok"])

    def test_missing_anchor_binary_fails_in_preflight_without_stopping_service(self):
        out = self._run_rollout(
            include_anchor_in_b=False,
            writer_anchors=[{"interface": P412_INTERFACE, "run_id": P412_RUN_ID}],
        )
        res = out["result"]
        self.assertFalse(res["ok"])
        self.assertEqual(res["phase"], "rolled_back", res)
        self.assertFalse(res.get("rollback_needed", True))
        self.assertIn("octopus-writer-anchor", res["forward_error"])
        self.assertEqual(out["final_gen"], "A")
        self.assertEqual(out["final_decl_gen"], "A")
        self.assertTrue(out["svc_active"])
        self.assertFalse(any(ev.startswith("ctl:stop") for ev in out["events"]))

    def test_backward_compatibility_without_writer_anchors(self):
        for anchors in (None, []):
            with self.subTest(writer_anchors=anchors):
                out = self._run_rollout(
                    include_anchor_in_b=False,
                    writer_anchors=anchors,
                )
                res = out["result"]
                self.assertEqual(res["phase"], "committed", res)
                self.assertEqual(out["final_gen"], "B")
                self.assertEqual(out["final_decl_gen"], "B")
                phases = [row["phase"] for row in res["history"]]
                self.assertNotIn("anchoring", phases)
                self.assertNotIn("anchored", phases)
                self.assertNotIn("writer_anchors_results", res)
                self.assertEqual(out["calls"], [])

    def test_watchdog_waits_during_long_anchoring_before_deadline(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            paired = Paired(base / "guard")
            pair_id = "pair-" + "a" * 20
            rec = paired.record_path(pair_id)
            rec.parent.mkdir(parents=True)
            j = {
                "schema_version": 1,
                "pair_id": pair_id,
                "phase": "anchoring",
                "deadline": int(time.time()) + 3000,
                "plan": {},
                "history": [{"phase": "anchoring", "ts": "2026-12-18T00:00:00Z"}],
            }
            rec.write_text(json.dumps(j))
            res = paired.rollback(pair_id, watchdog=True)
            self.assertTrue(res.get("watchdog_waiting"))
            self.assertEqual(res["phase"], "anchoring")
            self.assertEqual(paired.load(pair_id)["phase"], "anchoring")


if __name__ == "__main__":
    unittest.main()
