"""Workspace deployment topology and reference-architecture auditor."""

from .checker import (
    ArchitectureAuditError,
    ArchitectureReport,
    AuditFinding,
    UnsupportedTargetError,
    audit_manifest,
    audit_manifest_file,
    load_target_pack,
    run_benchmark,
)

__all__ = [
    "ArchitectureAuditError",
    "ArchitectureReport",
    "AuditFinding",
    "UnsupportedTargetError",
    "audit_manifest",
    "audit_manifest_file",
    "load_target_pack",
    "run_benchmark",
]
