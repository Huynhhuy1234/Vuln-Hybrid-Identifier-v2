"""Candidate V2 contract, path validation, IDs, and serialization tests."""

import json
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator

from module_static.core.contracts import Capability, Diagnostic, Finding
from module_static.core.exporter import SCHEMA_PATH, make_envelope, write_envelope


def _finding(path="a.php", line=2):
    """Build one evidence-bearing static PHP candidate."""
    return Finding(language="php", anchor={"file_path": path, "start_line": line,
        "end_line": line, "granularity": "sink"},
        cwe_hypotheses=[{"cwe": "CWE-79", "score": None, "score_type": None}],
        signals=[{"backend_id": "php-static", "kind": "static", "score": None}],
        evidence=[{"file_path": path, "kind": "source", "line": 1}],
        provenance=[{"backend_id": "php-static", "backend_version": "1",
                     "rule_id": "php-cwe-79", "model_id": None}])


def _envelope(findings=None, diagnostics=None, capabilities=None):
    """Export controlled findings with default empty metadata."""
    return make_envelope("test", findings or [], diagnostics or [], capabilities or [])


def test_empty_report_validates_against_v2_schema() -> None:
    """Even an empty completed report must satisfy the shipped schema."""
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    Draft202012Validator(schema).validate(_envelope())


def test_required_envelope_fields_are_present() -> None:
    """The envelope must identify project, scan, capabilities, and results."""
    required = {"schema_version", "project", "scan", "capabilities", "diagnostics", "candidates"}
    assert required <= _envelope().keys()


def test_candidate_has_required_fields() -> None:
    """A static finding must serialize all Candidate V2 required fields."""
    candidate = _envelope([_finding()])["candidates"][0]
    assert {"id", "anchor", "signals", "evidence", "paths", "unresolved", "provenance"} <= candidate.keys()


def test_candidate_id_is_deterministic() -> None:
    """The same location and evidence identity must yield the same ID."""
    first = _envelope([_finding()])["candidates"][0]["id"]
    second = _envelope([_finding()])["candidates"][0]["id"]
    assert first == second


def test_distinct_locations_have_distinct_ids() -> None:
    """Different sink lines must not collide within a report."""
    ids = [c["id"] for c in _envelope([_finding(line=2), _finding(line=3)])["candidates"]]
    assert len(ids) == len(set(ids)) == 2


def test_absolute_candidate_path_is_rejected() -> None:
    """An absolute source anchor must not escape the project boundary."""
    with pytest.raises(ValueError, match="Unsafe project-relative path"):
        _envelope([_finding("/tmp/a.php")])


def test_traversal_evidence_path_is_rejected() -> None:
    """Evidence cannot refer to a parent directory outside the project."""
    finding = _finding()
    finding.evidence[0]["file_path"] = "../outside.php"
    with pytest.raises(ValueError, match="Unsafe project-relative path"):
        _envelope([finding])


def test_incomplete_path_marks_candidate_incomplete() -> None:
    """An unfinished taint path must propagate incomplete analysis status."""
    finding = _finding()
    finding.paths = [{"steps": [], "complete": False}]
    assert _envelope([finding])["candidates"][0]["analysis_status"] == "incomplete"


def test_diagnostic_sets_limited_scan_status() -> None:
    """A diagnostic must prevent claiming an entirely unqualified scan."""
    envelope = _envelope(diagnostics=[Diagnostic("parse", "syntax error")])
    assert envelope["scan"]["status"] == "completed_with_limits"


def test_capability_metadata_is_serialized() -> None:
    """Declared partial PHP support must appear in the envelope."""
    cap = Capability("php", "php-static", "CWE-79", "partial")
    assert _envelope(capabilities=[cap])["capabilities"][0]["level"] == "partial"


def test_ml_only_candidate_needs_no_cwe_or_path() -> None:
    """A method warning may omit CWE hypotheses and taint evidence."""
    finding = _finding()
    finding.anchor["granularity"] = "method"
    finding.cwe_hypotheses = []
    finding.evidence = []
    finding.signals[0]["kind"] = "ml"
    assert _envelope([finding])["candidates"][0]["cwe_hypotheses"] == []


def test_report_write_is_readable_json(tmp_path: Path) -> None:
    """Atomic report writing must leave valid UTF-8 JSON on disk."""
    path = tmp_path / "nested" / "report.json"
    write_envelope(_envelope([_finding()]), path)
    assert json.loads(path.read_text(encoding="utf-8"))["schema_version"] == "2.0"
