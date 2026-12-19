"""Read Candidate V2 reports and distinguish scan coverage from findings."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator

SCHEMA = Path(__file__).parents[2] / "module_static" / "schemas" / "candidate.schema.json"


def read_report(path: Path) -> dict[str, Any]:
    """Read and validate an existing Candidate V2 JSON envelope.

    Args:
        path: Scanner output file.

    Returns:
        Validated envelope.
    """
    report = json.loads(path.read_text(encoding="utf-8"))
    schema = json.loads(SCHEMA.read_text(encoding="utf-8"))
    Draft202012Validator(schema).validate(report)
    ids = [item["id"] for item in report["candidates"]]
    if len(ids) != len(set(ids)):
        raise ValueError("Duplicate candidate identifiers")
    return report


def report_state(report: dict[str, Any], mode: str) -> str:
    """Classify coverage and ML availability before scoring detections.

    Args:
        report: Validated Candidate V2 envelope.
        mode: Requested mode, sast-only or hybrid.

    Returns:
        A state suitable for evaluation gating.
    """
    scan = report["scan"]
    status = scan.get("ml_status", {}).get("php", "unknown")
    if any(d.get("severity") == "error" for d in report["diagnostics"]):
        return "execution_failure"
    coverage = scan.get("coverage", {})
    discovery = coverage.get("discovery", {})
    semantic = coverage.get("semantic", {}).get("php", {})
    if discovery.get("excluded") or discovery.get("discovered", {}).get("php", 0) == 0:
        return "incomplete"
    if semantic.get("parsed_files", 0) == 0:
        return "incomplete"
    if any(d.get("stage") != "ml" for d in report["diagnostics"]):
        return "incomplete"
    if mode == "hybrid" and status != "available":
        return "ml_unavailable"
    if scan["status"] != "completed":
        return "incomplete"
    return "complete"
