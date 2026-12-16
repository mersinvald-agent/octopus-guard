import importlib.util
import unittest
from pathlib import Path
from unittest.mock import patch

spec = importlib.util.spec_from_file_location("runtime_audit_under_test", Path(__file__).resolve().parents[1] / "runtime-audit.py")
audit = importlib.util.module_from_spec(spec)
spec.loader.exec_module(audit)


class StallDiagnosticsTests(unittest.TestCase):
    def test_severity_routes_and_preserves_report(self):
        diagnostics = {"ok": True, "incidents": [
            {"severity": "crit", "kind": "orphaned_continuity_pending", "interface": "provider"},
            {"severity": "warn", "kind": "provider_or_intake_cpu_spin", "interface": "intake"},
        ]}
        root = Path("/fixture")
        report = {"critical": ["existing_critical"], "anomalies": ["existing_anomaly"]}
        with patch.object(audit, "diagnose", return_value=diagnostics) as scan:
            audit.include_stall_diagnostics(root, report)
        scan.assert_called_once_with(root)
        self.assertEqual(report["stall_diagnostics"], diagnostics)
        self.assertEqual(report["critical"], ["existing_critical", "orphaned_continuity_pending:provider"])
        self.assertEqual(report["anomalies"], ["existing_anomaly", "provider_or_intake_cpu_spin:intake"])

    def test_partial_scan_preserves_findings(self):
        report = {"critical": [], "anomalies": []}
        with patch.object(audit, "diagnose", return_value={"ok": False, "incidents": [],
                                                           "unavailable": ["continuity_ledger_index"]}):
            audit.include_stall_diagnostics(Path("/fixture"), report)
        self.assertEqual(report["anomalies"], ["stall_diagnostics_unavailable"])
        self.assertEqual(report["stall_diagnostics"]["unavailable"], ["continuity_ledger_index"])

    def test_failed_scan_is_not_reported_as_healthy(self):
        report = {"critical": [], "anomalies": []}
        with patch.object(audit, "diagnose", side_effect=OSError("test failure")):
            audit.include_stall_diagnostics(Path("/fixture"), report)
        self.assertEqual(report["anomalies"], ["stall_diagnostics_unavailable"])
        self.assertFalse(report["stall_diagnostics"]["ok"])
