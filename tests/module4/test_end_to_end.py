"""Offline integration against actual upstream schemas and Module 3 dry run."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path

import pytest

from module_sandbox.core.pipeline import RunOptions, run_pipeline
from module_verification.core.pipeline import verify


def _fixed_clock() -> datetime:
    return datetime(2026, 1, 1, tzinfo=UTC)


def test_real_module3_dry_run_is_not_tested(upstream: tuple[Path, Path, Path]) -> None:
    """Invoke Module 3 offline: two skips and no HTTP still mean not tested."""
    candidate, plan, trace = upstream
    executed = run_pipeline(plan, "php-mini-lab", trace, options=RunOptions(run_id="dry-test"))
    assert [item.status for item in executed.records] == ["skipped", "skipped"]
    assert executed.evidence == []
    report = verify(candidate, plan, trace, clock=_fixed_clock)
    assert report.summary.not_tested == 1
    assert report.summary.verified == 0
    assert report.findings[0].reason_codes == ["probe_not_executed"]
    assert report.findings[0].missing_requirements == []


def test_http_500_and_sql_log_are_not_verified(upstream: tuple[Path, Path, Path]) -> None:
    """Schema-valid synthetic HTTP/log evidence lacks a SQL proof oracle."""
    candidate, plan, trace_path = upstream
    candidate_doc = json.loads(candidate.read_text(encoding="utf-8"))
    candidate_doc["candidates"][0]["cwe_hypotheses"][0]["cwe"] = "CWE-89"
    candidate.write_text(json.dumps(candidate_doc), encoding="utf-8")
    plan_doc = json.loads(plan.read_text(encoding="utf-8"))
    plan_doc["plans"][0]["hypothesized_cwes"][0]["cwe"] = "CWE-89"
    plan.write_text(json.dumps(plan_doc), encoding="utf-8")
    trace = json.loads(trace_path.read_text(encoding="utf-8"))
    trace["execution_mode"] = "docker"
    trace["sandbox"]["runtime"] = "docker"
    trace["sandbox"]["image_digest"] = "sha256:synthetic"
    trace["evidence"] = [
        {
            "evidence_id": "LOG-1",
            "kind": "application_log",
            "excerpt": "SQL syntax error",
            "truncated": False,
        }
    ]
    for record, status, digest in zip(trace["records"], (200, 500), ("a", "b"), strict=True):
        record["status"] = "completed"
        record["reason_code"] = None
        record["request"] = {"method": "GET", "path": "/index.php", "parameter": "id"}
        record["response"] = {
            "status_code": status,
            "elapsed_ms": 1.0,
            "body_bytes": 5,
            "body_sha256": digest,
            "excerpt": "SQL syntax error" if status == 500 else "safe",
            "truncated": False,
        }
    trace["records"][1]["evidence_ids"] = ["LOG-1"]
    trace_path.write_text(json.dumps(trace), encoding="utf-8")
    report = verify(candidate, plan, trace_path, clock=_fixed_clock)
    assert report.findings[0].verdict == "inconclusive"
    assert report.findings[0].evidence_strength == "weak"
    assert report.summary.verified == 0


def test_deterministic_report_for_fixed_clock(upstream: tuple[Path, Path, Path]) -> None:
    """Stable input hashes and injected clock produce identical reports."""
    first = verify(*upstream, clock=_fixed_clock)
    second = verify(*upstream, clock=_fixed_clock)
    assert first.model_dump_json() == second.model_dump_json()


def test_evidence_collection_failure_is_finding_error(upstream: tuple[Path, Path, Path]) -> None:
    """Module 3 can retain HTTP response when later log collection fails."""
    candidate, plan, trace_path = upstream
    trace = json.loads(trace_path.read_text(encoding="utf-8"))
    trace["execution_mode"] = "docker"
    trace["sandbox"]["runtime"] = "docker"
    trace["records"][0]["status"] = "failed"
    trace["records"][0]["reason_code"] = "evidence_incomplete"
    trace["records"][0]["request"] = {"method": "GET", "path": "/index.php", "parameter": "id"}
    trace["records"][0]["response"] = {
        "status_code": 200,
        "elapsed_ms": 1.0,
        "body_bytes": 4,
        "body_sha256": "hash",
        "excerpt": "safe",
        "truncated": False,
    }
    trace_path.write_text(json.dumps(trace), encoding="utf-8")
    report = verify(candidate, plan, trace_path, clock=_fixed_clock)
    assert report.findings[0].verdict == "error"


def test_unsupported_cwe_is_explicit(upstream: tuple[Path, Path, Path]) -> None:
    """An unsupported CWE with an admissible probe stays inconclusive."""
    candidate, plan, trace_path = upstream
    candidate_doc = json.loads(candidate.read_text(encoding="utf-8"))
    candidate_doc["candidates"][0]["cwe_hypotheses"][0]["cwe"] = "CWE-999"
    candidate.write_text(json.dumps(candidate_doc), encoding="utf-8")
    plan_doc = json.loads(plan.read_text(encoding="utf-8"))
    plan_doc["plans"][0]["hypothesized_cwes"][0]["cwe"] = "CWE-999"
    plan.write_text(json.dumps(plan_doc), encoding="utf-8")
    trace = json.loads(trace_path.read_text(encoding="utf-8"))
    trace["execution_mode"] = "docker"
    trace["sandbox"]["runtime"] = "docker"
    for record in trace["records"]:
        record["status"] = "completed"
        record["reason_code"] = None
        record["request"] = {"method": "GET", "path": "/index.php", "parameter": "id"}
        record["response"] = {
            "status_code": 200,
            "elapsed_ms": 1.0,
            "body_bytes": 4,
            "body_sha256": "hash",
            "excerpt": "safe",
            "truncated": False,
        }
    trace_path.write_text(json.dumps(trace), encoding="utf-8")
    report = verify(candidate, plan, trace_path, clock=_fixed_clock)
    assert report.findings[0].verdict == "inconclusive"
    assert report.findings[0].reason_codes == ["unsupported_cwe"]


def test_cwe78_http_200_body_change_is_inconclusive(upstream: tuple[Path, Path, Path]) -> None:
    """CWE-78 HTTP 200 with changed response or shell output must not become not_reproduced."""
    candidate, plan, trace_path = upstream
    candidate_doc = json.loads(candidate.read_text(encoding="utf-8"))
    candidate_doc["candidates"][0]["cwe_hypotheses"][0]["cwe"] = "CWE-78"
    candidate.write_text(json.dumps(candidate_doc), encoding="utf-8")
    plan_doc = json.loads(plan.read_text(encoding="utf-8"))
    plan_doc["plans"][0]["hypothesized_cwes"][0]["cwe"] = "CWE-78"
    plan.write_text(json.dumps(plan_doc), encoding="utf-8")
    trace = json.loads(trace_path.read_text(encoding="utf-8"))
    trace["execution_mode"] = "docker"
    trace["sandbox"]["runtime"] = "docker"
    for record, digest, excerpt in zip(
        trace["records"],
        ("hash-a", "hash-b"),
        ("ok", "sh: 1: badcmd: command not found"),
        strict=True,
    ):
        record["status"] = "completed"
        record["reason_code"] = None
        record["request"] = {"method": "GET", "path": "/index.php", "parameter": "id"}
        record["response"] = {
            "status_code": 200,
            "elapsed_ms": 1.0,
            "body_bytes": len(excerpt),
            "body_sha256": digest,
            "excerpt": excerpt,
            "truncated": False,
        }
    trace_path.write_text(json.dumps(trace), encoding="utf-8")
    report = verify(candidate, plan, trace_path, clock=_fixed_clock)
    assert report.findings[0].verdict == "inconclusive"
    assert report.findings[0].evidence_strength == "weak"
    assert "response_hash_changed" in report.findings[0].reason_codes
    assert "shell_log_text" in report.findings[0].reason_codes


def test_ambiguous_cwe_preserves_error_priority(upstream: tuple[Path, Path, Path]) -> None:
    """Ambiguous static CWEs cannot overwrite a higher-priority runtime record defect."""
    candidate, plan, trace_path = upstream
    candidate_doc = json.loads(candidate.read_text(encoding="utf-8"))
    candidate_doc["candidates"][0]["cwe_hypotheses"] = [
        {"cwe": "CWE-79", "score": None, "score_type": None},
        {"cwe": "CWE-89", "score": None, "score_type": None},
    ]
    candidate.write_text(json.dumps(candidate_doc), encoding="utf-8")
    plan_doc = json.loads(plan.read_text(encoding="utf-8"))
    plan_doc["plans"][0]["hypothesized_cwes"] = [
        {"cwe": "CWE-79", "origin": "static"},
        {"cwe": "CWE-89", "origin": "static"},
    ]
    plan.write_text(json.dumps(plan_doc), encoding="utf-8")
    trace = json.loads(trace_path.read_text(encoding="utf-8"))
    trace["execution_mode"] = "docker"
    trace["sandbox"]["runtime"] = "docker"
    req = {"method": "GET", "path": "/index.php", "parameter": "id"}
    resp = {
        "status_code": 200,
        "elapsed_ms": 1.0,
        "body_bytes": 4,
        "body_sha256": "hash",
        "excerpt": "safe",
        "truncated": False,
    }
    trace["records"][0].update(
        status="failed", reason_code="evidence_incomplete", request=req, response=resp
    )
    trace["records"][1].update(status="completed", reason_code=None, request=req, response=resp)
    trace_path.write_text(json.dumps(trace), encoding="utf-8")
    report = verify(candidate, plan, trace_path, clock=_fixed_clock)
    assert report.findings[0].verdict == "error"
    assert report.findings[0].reason_codes == ["runtime_record_error"]
    assert report.findings[0].missing_requirements == []


def test_unplanned_candidate_and_non_transport_failure(upstream: tuple[Path, Path, Path]) -> None:
    """Sort multiple candidates stably and classify non-transport probe failures as error."""
    candidate, plan, trace_path = upstream
    candidate_doc = json.loads(candidate.read_text(encoding="utf-8"))
    second = dict(candidate_doc["candidates"][0])
    second["id"] = "CAND-0000000000000002"
    candidate_doc["candidates"] = [second, candidate_doc["candidates"][0]]
    candidate.write_text(json.dumps(candidate_doc), encoding="utf-8")
    trace = json.loads(trace_path.read_text(encoding="utf-8"))
    trace["execution_mode"] = "docker"
    trace["sandbox"]["runtime"] = "docker"
    req = {"method": "GET", "path": "/index.php", "parameter": "id"}
    resp = {
        "status_code": 200,
        "elapsed_ms": 1.0,
        "body_bytes": 4,
        "body_sha256": "hash",
        "excerpt": "safe",
        "truncated": False,
    }
    trace["records"][0].update(status="completed", reason_code=None, request=req, response=resp)
    trace["records"][1].update(
        status="failed", reason_code=None, request=req, response=None, transport_error=None
    )
    trace_path.write_text(json.dumps(trace), encoding="utf-8")
    report = verify(candidate, plan, trace_path, clock=_fixed_clock)
    assert [item.candidate_id for item in report.findings] == [
        "CAND-0000000000000001",
        "CAND-0000000000000002",
    ]
    assert report.findings[0].verdict == "error"
    assert report.findings[0].reason_codes == ["runtime_record_error"]
    assert report.findings[1].verdict == "not_tested"
    assert report.findings[1].reason_codes == ["missing_plan"]


def test_multi_probe_aggregates_weak_signal_truncation_and_strong_oracle(
    upstream: tuple[Path, Path, Path],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Signals, truncation, or strong oracles on probe #2/#3 are never dropped."""
    import module_verification.core.pipeline as m4_pipeline
    from module_verification.verification.base import RuleAssessment, RuleContext

    candidate, plan_path, trace_path = upstream
    candidate_doc = json.loads(candidate.read_text(encoding="utf-8"))
    candidate_doc["candidates"][0]["cwe_hypotheses"][0]["cwe"] = "CWE-89"
    candidate.write_text(json.dumps(candidate_doc), encoding="utf-8")

    plan_doc = json.loads(plan_path.read_text(encoding="utf-8"))
    plan_doc["plans"][0]["hypothesized_cwes"][0]["cwe"] = "CWE-89"
    probe_ev_ids = list(plan_doc["plans"][0]["test_cases"][1]["evidence_ids"])
    plan_doc["plans"][0]["test_cases"].extend(
        [
            {
                "test_id": "TEST-003",
                "kind": "security_probe",
                "input": {"id": "1'"},
                "expected_observation": "SQL probe 2",
                "evidence_ids": probe_ev_ids,
            },
            {
                "test_id": "TEST-004",
                "kind": "security_probe",
                "input": {"id": "1 AND 1=1"},
                "expected_observation": "SQL probe 3",
                "evidence_ids": probe_ev_ids,
            },
        ]
    )
    plan_path.write_text(json.dumps(plan_doc), encoding="utf-8")

    req = {"method": "GET", "path": "/index.php", "parameter": "id"}
    safe_resp = {
        "status_code": 200,
        "elapsed_ms": 1.0,
        "body_bytes": 4,
        "body_sha256": "same-hash",
        "excerpt": "safe",
        "truncated": False,
    }
    sql_err_resp = {
        "status_code": 500,
        "elapsed_ms": 2.0,
        "body_bytes": 16,
        "body_sha256": "err-hash",
        "excerpt": "SQL syntax error",
        "truncated": False,
    }
    truncated_resp = {**safe_resp, "truncated": True}

    def _write_trace(p2_resp: dict, p3_resp: dict) -> None:
        trace = json.loads(trace_path.read_text(encoding="utf-8"))
        trace["execution_mode"] = "docker"
        trace["sandbox"]["runtime"] = "docker"
        base_rec = {
            **trace["records"][0],
            "status": "completed",
            "reason_code": None,
            "request": req,
            "response": safe_resp,
        }
        p1_rec = {
            **trace["records"][1],
            "status": "completed",
            "reason_code": None,
            "request": req,
            "response": safe_resp,
        }
        p2_rec = {
            **p1_rec,
            "test_id": "TEST-003",
            "sequence_index": 2,
            "response": p2_resp,
        }
        p3_rec = {
            **p1_rec,
            "test_id": "TEST-004",
            "sequence_index": 3,
            "response": p3_resp,
        }
        trace["records"] = [base_rec, p1_rec, p2_rec, p3_rec]
        trace_path.write_text(json.dumps(trace), encoding="utf-8")

    # Case 1: Probe #1 clean, Probe #2 triggers SQL weak signal -> inconclusive (weak).
    _write_trace(sql_err_resp, safe_resp)
    report1 = verify(candidate, plan_path, trace_path, clock=_fixed_clock)
    assert report1.findings[0].verdict == "inconclusive"
    assert report1.findings[0].evidence_strength == "weak"
    assert "sql_error_text" in report1.findings[0].reason_codes

    # Case 2: Probe #1 & #2 clean, Probe #3 truncated -> inconclusive (truncated_capture).
    _write_trace(safe_resp, truncated_resp)
    report2 = verify(candidate, plan_path, trace_path, clock=_fixed_clock)
    assert report2.findings[0].verdict == "inconclusive"
    assert "truncated_capture" in report2.findings[0].reason_codes
    assert report2.findings[0].observation_summary is not None
    assert report2.findings[0].observation_summary.truncated is True

    # Case 3: Probe #1 clean, Probe #2 has strong oracle in real_lab -> verified (strong).
    _write_trace(safe_resp, safe_resp)

    def _mock_sql_rule(ctx: RuleContext) -> RuleAssessment:
        if ctx.probe.test_id == "TEST-003":
            return RuleAssessment((), True, (), ())
        return RuleAssessment((), False, ("trusted_sql_semantics_oracle",), ())

    monkeypatch.setitem(m4_pipeline.RULES, "CWE-89", _mock_sql_rule)
    monkeypatch.setattr(m4_pipeline, "classify_provenance", lambda _trace: "real_lab")
    report3 = verify(candidate, plan_path, trace_path, clock=_fixed_clock)
    assert report3.findings[0].verdict == "verified"
    assert report3.findings[0].evidence_strength == "strong"
    assert report3.findings[0].missing_requirements == []


def test_lab_db_oracle_verifies_cwe89_when_baseline_clean_and_probe_triggers_marker(
    upstream: tuple[Path, Path, Path],
) -> None:
    """Structured owned-lab DB error telemetry verifies CWE-89 only when absent on baseline."""
    candidate, plan, trace_path = upstream
    candidate_doc = json.loads(candidate.read_text(encoding="utf-8"))
    candidate_doc["candidates"][0]["cwe_hypotheses"][0]["cwe"] = "CWE-89"
    candidate.write_text(json.dumps(candidate_doc), encoding="utf-8")
    plan_doc = json.loads(plan.read_text(encoding="utf-8"))
    plan_doc["plans"][0]["hypothesized_cwes"][0]["cwe"] = "CWE-89"
    plan.write_text(json.dumps(plan_doc), encoding="utf-8")

    def _run_with_logs(baseline_log: str, probe_log: str):
        trace = json.loads(trace_path.read_text(encoding="utf-8"))
        trace["execution_mode"] = "docker"
        trace["sandbox"]["runtime"] = "docker"
        trace["sandbox"]["image_digest"] = "sha256:" + "a" * 64
        trace["sandbox"]["mounted_source_sha256"] = "b" * 64
        trace["evidence"] = [
            {
                "evidence_id": "LOG-BASE",
                "kind": "application_log",
                "excerpt": baseline_log,
                "truncated": False,
            },
            {
                "evidence_id": "LOG-PROBE",
                "kind": "application_log",
                "excerpt": probe_log,
                "truncated": False,
            },
        ]
        for record, digest, ev_id in zip(
            trace["records"], ("base-hash", "probe-hash"), ("LOG-BASE", "LOG-PROBE"), strict=True
        ):
            record["status"] = "completed"
            record["reason_code"] = None
            record["request"] = {"method": "GET", "path": "/index.php", "parameter": "id"}
            record["response"] = {
                "status_code": 200,
                "elapsed_ms": 10.0,
                "body_bytes": 12,
                "body_sha256": digest,
                "excerpt": "{}",
                "truncated": False,
            }
            record["evidence_ids"] = [ev_id]
        trace_path.write_text(json.dumps(trace), encoding="utf-8")
        return verify(candidate, plan, trace_path, clock=_fixed_clock)

    verified_report = _run_with_logs(
        "Apache request ok",
        "[WP_LAB_DB_ORACLE] sql_error=near \"'\": syntax error",
    )
    assert verified_report.summary.verified == 1
    assert verified_report.findings[0].verdict == "verified"
    assert verified_report.findings[0].evidence_strength == "strong"
    assert "trusted_cwe_oracle" in verified_report.findings[0].reason_codes

    # If baseline also triggers DB error marker, baseline_absent fails -> must not verify.
    noisy_report = _run_with_logs(
        "[WP_LAB_DB_ORACLE] sql_error=baseline failure",
        "[WP_LAB_DB_ORACLE] sql_error=probe failure",
    )
    assert noisy_report.summary.verified == 0
    assert noisy_report.findings[0].verdict == "inconclusive"
