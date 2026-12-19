"""Contract tests for actual Module 1 shaped records and strict output schemas."""

import json
from importlib.resources import files
from typing import Any

import pytest
from jsonschema import Draft202012Validator
from pydantic import ValidationError

from module_ai_agent.schemas import (
    CandidateEnvelope,
    EvidenceRef,
    HypothesisClaim,
    LLMGenerationDraft,
    PlanEnvelope,
    ReasoningResult,
    Target,
    TestCase,
    TestPlan,
)


def _envelope() -> dict:
    """Build a minimal valid Candidate V2 envelope."""
    return {
        "schema_version": "2.0",
        "project": {"name": "sample", "revision": None},
        "scan": {"scan_id": "abc", "status": "completed", "tool_version": "0.1.0"},
        "capabilities": [],
        "diagnostics": [],
        "candidates": [
            {
                "id": "CAND-0123456789ABCDEF",
                "language": "php",
                "anchor": {
                    "file_path": "a.php",
                    "start_line": 1,
                    "end_line": 1,
                    "granularity": "sink",
                },
                "cwe_hypotheses": [{"cwe": "CWE-89", "score": None, "score_type": None}],
                "analysis_status": "incomplete",
                "signals": [{"backend_id": "php-static", "kind": "static", "score": None}],
                "fused_score": None,
                "evidence": [{"kind": "sink", "file_path": "a.php", "line": 1}],
                "paths": [{"steps": [], "complete": False}],
                "unresolved": [],
                "entry_context": None,
                "provenance": [],
            }
        ],
    }


def _assert_no_open_objects(schema_node: Any) -> None:
    """Verify every JSON Schema object node forbids additionalProperties."""
    if isinstance(schema_node, dict):
        if schema_node.get("type") == "object":
            assert schema_node.get("additionalProperties") is False
            assert "properties" in schema_node
        for value in schema_node.values():
            _assert_no_open_objects(value)
    elif isinstance(schema_node, list):
        for item in schema_node:
            _assert_no_open_objects(item)


def test_round_trip() -> None:
    """Preserve Module 1 evidence and null fields in a round trip."""
    report = CandidateEnvelope.model_validate(_envelope())
    assert CandidateEnvelope.model_validate_json(report.model_dump_json()) == report
    assert (
        PlanEnvelope(
            schema_version="1.0", source_scan={"schema_version": "2.0", "scan_id": "abc"}
        ).plans
        == []
    )


def test_invalid_version_and_duplicate_id() -> None:
    """Reject incompatible versions and duplicate candidates."""
    report = _envelope()
    report["schema_version"] = "3.0"
    with pytest.raises(ValidationError):
        CandidateEnvelope.model_validate(report)
    report["schema_version"] = "2.0"
    report["candidates"].append(report["candidates"][0])
    with pytest.raises(ValidationError, match="duplicate"):
        CandidateEnvelope.model_validate(report)


def test_llm_models_are_strict_structured_output_compatible() -> None:
    """LLM-facing models must not emit open-ended additionalProperties objects."""
    _assert_no_open_objects(ReasoningResult.model_json_schema())
    _assert_no_open_objects(LLMGenerationDraft.model_json_schema())


def test_published_output_schema() -> None:
    """The checked-in JSON Schema matches PlanEnvelope and accepts full plans."""
    schema = json.loads(
        files("module_ai_agent.schemas")
        .joinpath("test_plan.schema.json")
        .read_text(encoding="utf-8")
    )
    assert PlanEnvelope.model_json_schema() == schema
    plan = TestPlan(
        plan_id="PLAN-0123456789ABCDEF",
        candidate_id="CAND-0123456789ABCDEF",
        language="php",
        hypothesized_cwes=[HypothesisClaim(cwe="CWE-89", origin="static")],
        readiness="ready",
        reasoning=ReasoningResult(
            summary="Untrusted input reaches SQL sink",
            observed_facts=["source at ev-001"],
            supporting_evidence_ids=["ev-001"],
            hypotheses=[HypothesisClaim(cwe="CWE-89", origin="static")],
            assumptions=[],
            uncertainties=[],
            missing_context=[],
            disposition="plausible",
        ),
        target=Target(method="GET", route="/search", parameter="id"),
        prerequisites=["Isolated sandbox"],
        test_cases=[
            TestCase(
                test_id="TEST-001",
                kind="baseline",
                input={"id": "1"},
                expected_observation="Baseline response",
                evidence_ids=["ev-001"],
            ),
            TestCase(
                test_id="TEST-002",
                kind="security_probe",
                input={"id": "1'"},
                expected_observation="Compare SQL error behavior",
                evidence_ids=["ev-001"],
            ),
        ],
        evidence_catalog=[
            EvidenceRef(evidence_id="ev-001", kind="source", file_path="a.php", line=1)
        ],
        diagnostics=[],
        provider="mock",
        model_id="deterministic-v1",
        prompt_version="reasoning-v2+generation-v2",
    )
    report = PlanEnvelope(
        schema_version="1.0",
        source_scan={"schema_version": "2.0", "scan_id": "abc"},
        plans=[plan],
    )
    Draft202012Validator(schema).validate(report.model_dump(mode="json"))
    with pytest.raises(ValidationError):
        PlanEnvelope(source_scan={"schema_version": "2.0", "scan_id": "abc"})
