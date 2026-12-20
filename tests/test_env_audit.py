import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from env_audit.checker import (
    ArchitectureAuditError,
    UnsupportedTargetError,
    audit_manifest,
    audit_manifest_file,
    run_benchmark,
)


class WorkspaceArchAuditTests(unittest.TestCase):
    def _compliant_manifest(self, target: str) -> dict:
        return {
            "deployment_name": f"prod-{target}",
            "target": target,
            "control_plane": {
                "replicas": 2,
                "multi_region": False,
                "tls_enabled": True,
                "wildcard_dns": True,
            },
            "database": {
                "mode": "external_managed",
                "engine_version": 15,
                "iam_auth": True,
                "daily_backups": True,
            },
            "provisioner": {
                "isolated_daemons": 2,
                "sandboxed": True,
                "terraform_pinned": True,
            },
            "ai_governance": {
                "gateway_enabled": True,
                "agent_firewall_enabled": True,
                "audit_logging": True,
            },
            "network": {
                "air_gapped": False,
                "private_subnet": True,
            },
        }

    def test_normal_case_passes_compliant_topologies_across_all_targets(self) -> None:
        for target in ("aws", "gcp", "azure", "kubernetes"):
            report = audit_manifest(self._compliant_manifest(target))
            self.assertEqual(report.target, target)
            self.assertTrue(report.ready, f"expected {target} ready, got blockers: {report.findings}")
            self.assertEqual(report.blocker_count, 0)
            self.assertEqual(report.risk_score, 0)

    def test_empty_input_rejects_empty_or_none_manifest(self) -> None:
        with self.assertRaises(ArchitectureAuditError):
            audit_manifest(None)  # type: ignore[arg-type]
        with self.assertRaises(ArchitectureAuditError):
            audit_manifest({})

    def test_malformed_input_rejects_unknown_target_and_invalid_types(self) -> None:
        bad = self._compliant_manifest("aws")
        bad["target"] = "baremetal-unknown"
        with self.assertRaises(UnsupportedTargetError):
            audit_manifest(bad)

        bad_replicas = self._compliant_manifest("kubernetes")
        bad_replicas["control_plane"]["replicas"] = "two"
        with self.assertRaises(ArchitectureAuditError):
            audit_manifest(bad_replicas)

    def test_boundary_value_min_postgres_version_and_max_risk_threshold(self) -> None:
        boundary_pass = self._compliant_manifest("aws")
        boundary_pass["database"]["engine_version"] = 13
        report_ok = audit_manifest(boundary_pass)
        self.assertEqual(report_ok.blocker_count, 0)

        boundary_fail = self._compliant_manifest("aws")
        boundary_fail["database"]["engine_version"] = 12
        report_old = audit_manifest(boundary_fail)
        self.assertFalse(report_old.ready)
        self.assertTrue(any(f.rule_id == "DB_UNSUPPORTED_VERSION" for f in report_old.findings))

    def test_dependency_failure_missing_or_invalid_json_manifest_and_pack(self) -> None:
        with self.assertRaises(ArchitectureAuditError):
            audit_manifest_file(Path("/nonexistent/path/manifest.json"))

        with tempfile.TemporaryDirectory() as tmp:
            corrupt = Path(tmp) / "broken.json"
            corrupt.write_text("{not valid json", encoding="utf-8")
            with self.assertRaises(ArchitectureAuditError):
                audit_manifest_file(corrupt)

            missing_packs = Path(tmp) / "empty_packs"
            missing_packs.mkdir()
            with self.assertRaises(UnsupportedTargetError):
                audit_manifest(self._compliant_manifest("aws"), packs_dir=missing_packs)

    def test_invariant_property_risk_bounds_and_benchmark_recall_6_of_6(self) -> None:
        bench = run_benchmark()
        self.assertEqual(bench["total_cases"], 6)
        self.assertEqual(bench["baseline_caught"], 0)
        self.assertEqual(bench["caught"], 6)
        self.assertEqual(bench["recall"], 1.0)
        for case in bench["results"]:
            self.assertGreaterEqual(case["risk_score"], 0)
            self.assertLessEqual(case["risk_score"], 100)

    def test_cli_exit_codes_for_ready_blocked_and_benchmark(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            good_path = Path(tmp) / "good.json"
            good_path.write_text(json.dumps(self._compliant_manifest("gcp")), encoding="utf-8")
            proc_ok = subprocess.run(
                [sys.executable, "-m", "env_audit", "audit", str(good_path)],
                capture_output=True,
                text=True,
            )
            self.assertEqual(proc_ok.returncode, 0, proc_ok.stderr)

            bad = self._compliant_manifest("azure")
            bad["database"]["mode"] = "bundled"
            bad["ai_governance"]["agent_firewall_enabled"] = False
            bad_path = Path(tmp) / "bad.json"
            bad_path.write_text(json.dumps(bad), encoding="utf-8")
            proc_fail = subprocess.run(
                [sys.executable, "-m", "env_audit", "audit", str(bad_path)],
                capture_output=True,
                text=True,
            )
            self.assertEqual(proc_fail.returncode, 1)


if __name__ == "__main__":
    unittest.main()
