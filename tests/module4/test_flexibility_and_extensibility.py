"""Tests for Module 4 extensible CWE verifiers, exploratory CWE resolution, and summary preservation."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path

import pytest

from module_verification.core.pipeline import verify
from module_verification.monitoring.provider import (
    LAB_DESER_ORACLE_MARKER,
    _CWE_ORACLE_SPECS,
    register_oracle_spec,
)
from module_verification.verification.base import RuleAssessment, RuleContext, build_assessment
from module_verification.verification.registry import (
    RULES,
    list_supported_cwes,
    register_rule,
)


def _fixed_clock() -> datetime:
    return datetime(2026, 12, 17, 6, 0, 0, tzinfo=UTC)


def test_builtin_extended_cwes_registered() -> None:
    """Module 4 natively supports 8 core PHP/WordPress CWEs."""
    supported = set(list_supported_cwes())
    for cwe in ("CWE-89", "CWE-79", "CWE-78", "CWE-22", "CWE-502", "CWE-918", "CWE-601", "CWE-862"):
        assert cwe in supported


def test_cwe502_deserialization_oracle_verifies_end_to_end(
    upstream: tuple[Path, Path, Path],
) -> None:
    """CWE-502 verifies when owned-lab Docker telemetry emits the deserialization oracle marker."""
    candidate, plan, trace_path = upstream
    cand_doc = json.loads(candidate.read_text(encoding="utf-8"))
    cand_doc["candidates"][0]["cwe_hypotheses"][0]["cwe"] = "CWE-502"
    candidate.write_text(json.dumps(cand_doc), encoding="utf-8")

    plan_doc = json.loads(plan.read_text(encoding="utf-8"))
    plan_doc["plans"][0]["hypothesized_cwes"][0]["cwe"] = "CWE-502"
    plan.write_text(json.dumps(plan_doc), encoding="utf-8")

    trace = json.loads(trace_path.read_text(encoding="utf-8"))
    trace["execution_mode"] = "docker"
    trace["sandbox"]["runtime"] = "docker"
    trace["sandbox"]["image_ref"] = "vuln-hybrid/wp-plugin-lab:1.0"
    trace["sandbox"]["image_digest"] = "sha256:" + "a" * 64
    trace["sandbox"]["lab_config_sha256"] = "e" * 64
    trace["sandbox"]["mounted_source_sha256"] = "b" * 64
    trace["evidence"] = [
        {
            "evidence_id": "LOG-DESER-1",
            "kind": "application_log",
            "excerpt": f"{LAB_DESER_ORACLE_MARKER}object_instantiated\n",
            "truncated": False,
        }
    ]
    for rec in trace["records"]:
        rec["status"] = "completed"
        rec["reason_code"] = None
        rec["request"] = {"method": "GET", "path": "/index.php", "parameter": "id"}
        rec["response"] = {
            "status_code": 200,
            "elapsed_ms": 5.0,
            "body_bytes": 12,
            "body_sha256": "basehash" if rec["role"] == "baseline" else "probehash",
            "excerpt": "ok",
            "truncated": False,
        }
        rec["evidence_ids"] = ["LOG-DESER-1"] if rec["role"] == "probe" else []
    trace_path.write_text(json.dumps(trace), encoding="utf-8")

    report = verify(candidate, plan, trace_path, clock=_fixed_clock)
    assert report.findings[0].cwe_id == "CWE-502"
    assert report.findings[0].verdict == "verified"
    assert report.findings[0].evidence_strength == "strong"


def test_custom_cwe_rule_and_oracle_registration(
    upstream: tuple[Path, Path, Path], monkeypatch: pytest.MonkeyPatch
) -> None:
    """New CWE rules and oracle markers can be registered dynamically without modifying core files."""
    monkeypatch.setitem(RULES, "CWE-94", RULES.get("CWE-94"))  # cleaned up by monkeypatch
    monkeypatch.setitem(_CWE_ORACLE_SPECS, "CWE-94", _CWE_ORACLE_SPECS.get("CWE-94"))

    def _cwe94_rule(ctx: RuleContext) -> RuleAssessment:
        return build_assessment(ctx, "eval_marker", ())

    register_rule("CWE-94", _cwe94_rule)
    register_oracle_spec("CWE-94", "eval_marker", "[WP_LAB_EVAL_ORACLE] hit=", "lab-eval-oracle")

    candidate, plan, trace_path = upstream
    cand_doc = json.loads(candidate.read_text(encoding="utf-8"))
    # Also test ML-only candidate (empty cwe_hypotheses) resolved via M2 exploratory CWE!
    cand_doc["candidates"][0]["cwe_hypotheses"] = []
    candidate.write_text(json.dumps(cand_doc), encoding="utf-8")

    plan_doc = json.loads(plan.read_text(encoding="utf-8"))
    plan_doc["plans"][0]["hypothesized_cwes"] = [{"cwe": "CWE-94", "origin": "ai"}]
    plan.write_text(json.dumps(plan_doc), encoding="utf-8")

    trace = json.loads(trace_path.read_text(encoding="utf-8"))
    trace["execution_mode"] = "docker"
    trace["sandbox"]["runtime"] = "docker"
    trace["sandbox"]["image_ref"] = "vuln-hybrid/wp-plugin-lab:1.0"
    trace["sandbox"]["image_digest"] = "sha256:" + "c" * 64
    trace["sandbox"]["lab_config_sha256"] = "f" * 64
    trace["sandbox"]["mounted_source_sha256"] = "d" * 64
    trace["evidence"] = [
        {
            "evidence_id": "LOG-EVAL-1",
            "kind": "application_log",
            "excerpt": "[WP_LAB_EVAL_ORACLE] hit=1\n",
            "truncated": False,
        }
    ]
    for rec in trace["records"]:
        rec["status"] = "completed"
        rec["reason_code"] = None
        rec["request"] = {"method": "GET", "path": "/index.php", "parameter": "id"}
        rec["response"] = {
            "status_code": 200,
            "elapsed_ms": 2.0,
            "body_bytes": 4,
            "body_sha256": "h1" if rec["role"] == "baseline" else "h2",
            "excerpt": "ok",
            "truncated": False,
        }
        rec["evidence_ids"] = ["LOG-EVAL-1"] if rec["role"] == "probe" else []
    trace_path.write_text(json.dumps(trace), encoding="utf-8")

    report = verify(candidate, plan, trace_path, clock=_fixed_clock)
    assert report.findings[0].cwe_id == "CWE-94"
    assert report.findings[0].verdict == "verified"
