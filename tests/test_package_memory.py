"""Fail-closed coverage for the package gate's runtime memory exception."""
import json

import io
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

from octopus_guard.gates import check_packages

OWNER = "artifact-system-library"
PACKAGE = "driver.system_room"
IDENTITY = "memory-20261216t155134z-paired-rollout-0866d958"
OTHER = "memory-20261216t155145z-another-note-fedcba98"
NOTE = f"entries/{IDENTITY}.json"
USAGE = f"usage/{IDENTITY}/2026-12-16.json"
CORRECTION = f"corrections/{IDENTITY}/{OTHER}.json"


def write(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data), encoding="utf-8")
    path.chmod(0o600)


def fixture(tmp_path):
    owner = tmp_path / "registry/artifact" / OWNER
    receipt = tmp_path / f"client/package-state/receipts/{PACKAGE}.json"
    note = dict(schema_version=1, id=IDENTITY, selection={}, scope={"ee_ids": ["ee_example"]},
                state="withdrawn", content={"text": "test"}, applicability="test",
                description="test", title="test")
    ref = dict(id=IDENTITY, revision="f" * 64, scope_ee_ids=["ee_example"])
    write(owner / NOTE, note)
    write(owner / CORRECTION, dict(schema_version=1, corrected=ref,
         by={**ref, "id": OTHER, "saved_at": "2026-12-16T16:00:00Z", "title": "test"}))
    write(owner / USAGE, dict(schema_version=1, entry_id=IDENTITY, day="2026-12-16",
                             revision="a" * 64, run="run_example"))
    inventory = lambda paths: [dict(path=p, sha256="b" * 64, mode=0o600) for p in paths]
    shipped = ["artifact.json", "entries/framework-authoring.json"]
    baseline = dict(schema="octopus.local_package_receipt", schema_version=2, package_id=PACKAGE,
                    members=[dict(registry_kind="artifact", owner=OWNER, target=f"artifact/{OWNER}",
                                  source_files=inventory(shipped),
                                  materialized_files=inventory(shipped + [NOTE, USAGE, CORRECTION]))])
    write(receipt, baseline)
    row = dict(registry_kind="artifact", owner=OWNER, path=NOTE, reason="modified")
    report = dict(schema_version=1, ok=False, issues=[], transfers=[],
                  packages=[dict(id=PACKAGE, receipt_state="valid", files=[row], issues=[]),
                            dict(id="world_telegram", receipt_state="valid", files=[], issues=[])])
    result = dict(returncode=1, data=report, parse_error=None, stderr="", duration_ms=1)
    return tmp_path, owner, receipt, report, result


def all_supported_modified_memory(setup):
    root, _, _, report, _ = setup
    rows = report["packages"][0]["files"]
    rows.extend({**rows[0], "path": path} for path in (CORRECTION, USAGE))
    result = check(root, setup[-1])
    assert result["ok"] and not result["data"]["ok"] and result["returncode"] == 1
    assert [r["path"] for r in result["ignored_runtime_memory_files"]] == [NOTE, CORRECTION, USAGE]


CASES = [
    "descriptor", "shipped_framework", "shipped_memory", "custom", "other_package",
    "other_owner", "wrong_kind", "bad_json", "bad_schema", "wrong_id", "unexpected_selection",
    "top_issues", "package_issues", "transfer", "invalid_receipt_state", "no_receipt",
    "broken_receipt", "no_source_files", "empty_source_files", "symlink", "parent_symlink",
    "receipt_symlink", "missing", "missing_reason", "mode_changed", "unexpected_exit",
    "traversal", "invalid_usage_date", "wrong_correction_path", "duplicate_receipt_key",
]


def rejects_mixed_or_unproven_drift(setup, case):
    root, owner, receipt, report, command = setup
    pkg, other = report["packages"]
    row = pkg["files"][0]
    p = owner / NOTE
    if case in ("descriptor", "shipped_framework", "custom", "traversal"):
        row["path"] = {"descriptor": "artifact.json", "shipped_framework": "entries/framework-authoring.json",
                       "custom": "entries/custom.json", "traversal": "entries/../" + NOTE}[case]
    elif case in ("shipped_memory", "no_source_files", "empty_source_files"):
        d = json.loads(receipt.read_text())
        m = d["members"][0]
        if case == "shipped_memory":
            m["source_files"].append(next(f for f in m["materialized_files"] if f["path"] == NOTE))
        elif case == "no_source_files":
            del m["source_files"]
        else:
            m["source_files"] = []
        write(receipt, d)
    elif case == "other_package":
        other["files"].append(dict(row))
    elif case == "other_owner":
        row["owner"] = "world_telegram"
    elif case == "wrong_kind":
        row["registry_kind"] = "interface"
    elif case == "bad_json":
        p.write_text('{"bad":NaN}')
    elif case in ("bad_schema", "wrong_id", "unexpected_selection"):
        d = json.loads(p.read_text())
        k, value = {"bad_schema": ("schema_version", True), "wrong_id": ("id", OTHER),
                    "unexpected_selection": ("selection", {"tools": ["tool"]})}[case]
        d[k] = value
        write(p, d)
    elif case == "top_issues":
        report["issues"] = [{}]
    elif case == "package_issues":
        other["issues"] = [{}]
    elif case == "transfer":
        report["transfers"] = [{}]
    elif case == "invalid_receipt_state":
        other["receipt_state"] = "missing"
    elif case == "no_receipt":
        receipt.unlink()
    elif case == "broken_receipt":
        receipt.write_text("{not JSON")
    elif case == "symlink":
        outside = p.rename(root / "outside.json")
        p.symlink_to(outside)
    elif case == "parent_symlink":
        outside = p.parent.rename(root / "outside")
        p.parent.symlink_to(outside)
    elif case == "receipt_symlink":
        outside = receipt.rename(root / "outside-receipt.json")
        receipt.symlink_to(outside)
    elif case == "missing":
        p.unlink()
    elif case == "missing_reason":
        row["reason"] = "missing"
    elif case == "mode_changed":
        p.chmod(0o700)
    elif case == "unexpected_exit":
        command["returncode"] = 124
    elif case == "invalid_usage_date":
        row["path"] = USAGE
        p = owner / USAGE
        d = json.loads(p.read_text())
        write(p, {**d, "day": "2026-12-17"})
    elif case == "wrong_correction_path":
        row["path"] = CORRECTION
        p = owner / CORRECTION
        d = json.loads(p.read_text())
        d["by"]["id"] = IDENTITY
        write(p, d)
    elif case == "duplicate_receipt_key":
        receipt.write_text('{"schema":"bogus",' + receipt.read_text()[1:])
    else:
        raise AssertionError(case)
    result = check(root, setup[-1])
    assert not result["ok"] and "ignored_runtime_memory_files" not in result


def paired_gc_gate_diagnostics_json(tmp_path):
    from octopus_guard.cli import main
    from octopus_guard.paired import Paired, require_gates

    def gc_failure(*args, **kw):
        require_gates({"ok": False, "failed_gates": ["packages"],
                       "gates": {"packages": {"reason": "drift outside existing runtime memory JSON"}}},
                      "target health gates failed")

    out = io.StringIO()
    with patch.object(Paired, "gc", gc_failure), redirect_stdout(out):
        assert main(["paired-gc", "pair-" + "f" * 20, "--json", "--state-dir", str(tmp_path)]) == 1
    result = json.loads(out.getvalue())
    assert result["failed_gates"] == ["packages"]
    assert result["gate_reasons"] == {"packages": "drift outside existing runtime memory JSON"}
    assert "packages" in result["error"]



def check(root, command):
    with patch("octopus_guard.gates._run_json_command", return_value=command):
        return check_packages(root, octopus_bin="/bin/false")


class TestRuntimeMemoryGate(unittest.TestCase):
    def test_all_supported_modified_memory(self):
        with tempfile.TemporaryDirectory() as tmp:
            all_supported_modified_memory(fixture(Path(tmp)))

    def test_rejects_mixed_or_unproven_drift(self):
        for case in CASES:
            with self.subTest(case=case), tempfile.TemporaryDirectory() as tmp:
                rejects_mixed_or_unproven_drift(fixture(Path(tmp)), case)

    def test_paired_gc_gate_diagnostics_json(self):
        with tempfile.TemporaryDirectory() as tmp:
            paired_gc_gate_diagnostics_json(Path(tmp))
