"""CLI entry point for workspace-arch-audit."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .checker import ArchitectureAuditError, audit_manifest_file, run_benchmark


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="env_audit",
        description="Validate cloud development and AI agent workspace topology manifests.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    audit_p = sub.add_parser("audit", help="Audit a single JSON topology manifest.")
    audit_p.add_argument("manifest", help="Path to deployment manifest JSON.")

    sub.add_parser("benchmark", help="Run the judged misconfiguration detection benchmark.")

    args = parser.parse_args(argv)
    try:
        if args.command == "audit":
            report = audit_manifest_file(Path(args.manifest))
            print(json.dumps(report.to_dict(), indent=2))
            return 0 if report.ready else 1
        if args.command == "benchmark":
            summary = run_benchmark()
            print(json.dumps(summary, indent=2))
            return 0 if summary["caught"] == summary["total_cases"] else 1
    except ArchitectureAuditError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
