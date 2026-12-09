"""Deterministic, validated Candidate V2 export."""

from __future__ import annotations

import hashlib
import json
import os
import tempfile
from dataclasses import asdict
from pathlib import Path, PurePosixPath
from typing import Any

from jsonschema import Draft202012Validator

from module_static.core.contracts import Capability, Diagnostic, Finding
from module_static.core.fusion import fuse

SCHEMA_PATH = Path(__file__).parents[1] / "schemas" / "candidate.schema.json"


def _relative_path(value: str) -> str:
    """Reject absolute and escaping paths in exported findings."""
    normalized = value.replace("\\", "/")
    path = PurePosixPath(normalized)
    if path.is_absolute() or ":" in normalized.split("/")[0] or ".." in path.parts:
        raise ValueError(f"Unsafe project-relative path: {value}")
    return normalized


def _validate_paths(value: Any) -> None:
    """Check every nested file_path, including evidence and path steps."""
    if isinstance(value, dict):
        for key, item in value.items():
            if key == "file_path" and item is not None:
                _relative_path(item)
            else:
                _validate_paths(item)
    elif isinstance(value, list):
        for item in value:
            _validate_paths(item)


def _candidate_id(project_name: str, revision: str | None, finding: Finding) -> str:
    """Hash stable candidate identity independently of discovery order."""
    identity = [
        project_name,
        revision,
        finding.language,
        finding.anchor,
        finding.cwe_hypotheses,
        [item.get("backend_id") for item in finding.provenance],
    ]
    digest = hashlib.sha256(json.dumps(identity, sort_keys=True).encode()).hexdigest()[:16]
    return f"CAND-{digest.upper()}"


def make_envelope(
    project_name: str,
    findings: list[Finding],
    diagnostics: list[Diagnostic],
    capabilities: list[Capability],
    *,
    revision: str | None = None,
) -> dict[str, Any]:
    """Build and validate a report without inventing scores or paths."""
    candidates = []
    for finding in fuse(findings):
        finding.anchor["file_path"] = _relative_path(finding.anchor["file_path"])
        for evidence in finding.evidence:
            if "file_path" in evidence:
                evidence["file_path"] = _relative_path(evidence["file_path"])
        for path in finding.paths:
            if not path.get("complete"):
                finding.analysis_status = "incomplete"
        if finding.unresolved:
            finding.analysis_status = "incomplete"
        candidate = asdict(finding)
        _validate_paths(candidate)
        candidate["id"] = _candidate_id(project_name, revision, finding)
        candidate["fused_score"] = None
        candidates.append(candidate)
    candidates.sort(key=lambda item: item["id"])
    limits = bool(diagnostics) or any(
        item["analysis_status"] == "incomplete" for item in candidates
    )
    envelope = {
        "schema_version": "2.0",
        "project": {"name": project_name, "revision": revision},
        "scan": {
            "scan_id": hashlib.sha256(
                json.dumps([project_name, revision, [item["id"] for item in candidates]]).encode()
            ).hexdigest()[:16],
            "status": "completed_with_limits" if limits else "completed",
            "tool_version": "0.1.0",
        },
        "capabilities": [asdict(item) for item in capabilities],
        "diagnostics": [asdict(item) for item in diagnostics],
        "candidates": candidates,
    }
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    Draft202012Validator(schema).validate(envelope)
    return envelope


def write_envelope(envelope: dict[str, Any], output: Path) -> None:
    """Atomically write a validated UTF-8 report."""
    output.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary = tempfile.mkstemp(prefix=".candidate-", dir=output.parent)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
            json.dump(envelope, stream, ensure_ascii=False, indent=2, sort_keys=True)
            stream.write("\n")
        os.replace(temporary, output)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)
