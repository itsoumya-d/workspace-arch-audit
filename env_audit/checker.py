"""Core rule-pack evaluator for cloud developer workspace topologies."""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

DEFAULT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_PACKS_DIR = DEFAULT_ROOT / "packs"
DEFAULT_BENCHMARK_FILE = DEFAULT_ROOT / "benchmarks" / "cases.json"


class ArchitectureAuditError(ValueError):
    """Raised when a manifest or rule pack is empty, missing, or malformed."""


class UnsupportedTargetError(ArchitectureAuditError):
    """Raised when the requested cloud or cluster target has no installed pack."""


@dataclass(frozen=True)
class AuditFinding:
    rule_id: str
    severity: str
    field: str
    expected: Any
    actual: Any
    risk_points: int
    message: str
    remediation: str
    source_url: str


@dataclass(frozen=True)
class ArchitectureReport:
    deployment_name: str
    target: str
    rules_as_of: str
    ready: bool
    risk_score: int
    blocker_count: int
    warning_count: int
    checked_rules: int
    findings: tuple[AuditFinding, ...]

    def to_dict(self) -> dict[str, Any]:
        payload = asdict(self)
        payload["findings"] = [asdict(f) for f in self.findings]
        return payload


def _read_json(path: Path) -> Any:
    if not path.is_file():
        raise ArchitectureAuditError(f"file not found: {path}")
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ArchitectureAuditError(f"invalid JSON in {path}: {exc}") from exc


def load_target_pack(target: str, packs_dir: Path = DEFAULT_PACKS_DIR) -> dict[str, Any]:
    if not isinstance(target, str) or not target.strip():
        raise ArchitectureAuditError("manifest target must be a non-empty string")
    clean_target = target.strip().lower()
    if "/" in clean_target or "\\" in clean_target or ".." in clean_target:
        raise UnsupportedTargetError(f"unsupported target name: {target!r}")
    pack_file = packs_dir / clean_target / "rules.json"
    if not pack_file.is_file():
        raise UnsupportedTargetError(f"no rule pack installed for target {clean_target!r}")
    pack = _read_json(pack_file)
    if not isinstance(pack, dict) or not isinstance(pack.get("rules"), list):
        raise ArchitectureAuditError(f"malformed rule pack in {pack_file}")
    return pack


def _lookup_field(data: dict[str, Any], dotted_field: str) -> Any:
    cur: Any = data
    for part in dotted_field.split("."):
        if not isinstance(cur, dict) or part not in cur:
            return None
        cur = cur[part]
    return cur


def _rule_passes(actual: Any, op: str, expected: Any) -> bool:
    if op == "eq":
        return actual is expected if isinstance(expected, bool) else actual == expected
    if op == "gte":
        if isinstance(actual, bool) or not isinstance(actual, (int, float)):
            return False
        return actual >= expected
    raise ArchitectureAuditError(f"unsupported rule operator: {op!r}")


def _validate_manifest_structure(manifest: Any) -> dict[str, Any]:
    if not isinstance(manifest, dict) or not manifest:
        raise ArchitectureAuditError("manifest must be a non-empty JSON object")
    cp = manifest.get("control_plane")
    if cp is not None:
        if not isinstance(cp, dict):
            raise ArchitectureAuditError("control_plane must be an object")
        replicas = cp.get("replicas")
        if replicas is not None and (isinstance(replicas, bool) or not isinstance(replicas, int)):
            raise ArchitectureAuditError("control_plane.replicas must be an integer")
    return manifest


def audit_manifest(
    manifest: dict[str, Any],
    *,
    packs_dir: Path = DEFAULT_PACKS_DIR,
) -> ArchitectureReport:
    """Validate one deployment manifest against its cloud or Kubernetes rule pack."""
    valid = _validate_manifest_structure(manifest)
    target = valid.get("target")
    pack = load_target_pack(target, packs_dir=packs_dir)

    findings: list[AuditFinding] = []
    raw_risk = 0
    for rule in pack["rules"]:
        field = rule["field"]
        actual = _lookup_field(valid, field)
        if not _rule_passes(actual, rule["op"], rule["expected"]):
            pts = int(rule.get("risk_points", 15))
            raw_risk += pts
            findings.append(
                AuditFinding(
                    rule_id=rule["id"],
                    severity=rule["severity"],
                    field=field,
                    expected=rule["expected"],
                    actual=actual,
                    risk_points=pts,
                    message=rule["message"],
                    remediation=rule["remediation"],
                    source_url=rule["source_url"],
                )
            )

    blockers = sum(1 for f in findings if f.severity == "blocker")
    warnings = sum(1 for f in findings if f.severity == "warning")
    risk_score = max(0, min(100, raw_risk))
    return ArchitectureReport(
        deployment_name=str(valid.get("deployment_name") or "unnamed-deployment"),
        target=pack["target"],
        rules_as_of=str(pack.get("rules_as_of", "")),
        ready=(blockers == 0),
        risk_score=risk_score,
        blocker_count=blockers,
        warning_count=warnings,
        checked_rules=len(pack["rules"]),
        findings=tuple(findings),
    )


def audit_manifest_file(
    manifest_path: Path,
    *,
    packs_dir: Path = DEFAULT_PACKS_DIR,
) -> ArchitectureReport:
    data = _read_json(Path(manifest_path))
    return audit_manifest(data, packs_dir=packs_dir)


def run_benchmark(
    benchmark_path: Path = DEFAULT_BENCHMARK_FILE,
    packs_dir: Path = DEFAULT_PACKS_DIR,
) -> dict[str, Any]:
    """Measure detection recall across the judged misconfiguration fixture suite."""
    cases = _read_json(Path(benchmark_path))
    if not isinstance(cases, list) or not cases:
        raise ArchitectureAuditError("benchmark cases must be a non-empty list")

    caught = 0
    results: list[dict[str, Any]] = []
    for entry in cases:
        report = audit_manifest(entry["manifest"], packs_dir=packs_dir)
        matched = any(f.rule_id == entry["expected_rule"] for f in report.findings)
        if matched:
            caught += 1
        results.append(
            {
                "name": entry["name"],
                "expected_rule": entry["expected_rule"],
                "matched": matched,
                "risk_score": report.risk_score,
                "blocker_count": report.blocker_count,
            }
        )

    total = len(cases)
    return {
        "total_cases": total,
        "baseline_caught": 0,
        "caught": caught,
        "recall": round(caught / total, 4),
        "results": results,
    }
