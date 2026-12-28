"""Offline Module 1 to Module 2 integration, Java, exploratory, and isolation tests."""

import json
from pathlib import Path

from module_ai_agent.cli import main
from module_ai_agent.core.pipeline import run_pipeline, write_plans
from module_ai_agent.llm.providers import MockProvider
from module_ai_agent.schemas import PlanEnvelope
from module_static.orchestrator import scan_project
from tests.module2.test_contracts import _envelope


def test_real_module1_output_and_cli(tmp_path: Path) -> None:
    """Consume a real Module 1 scan without executing target tests."""
    source = tmp_path / "source"
    source.mkdir()
    (source / "a.php").write_text("<?php echo $_GET['x'];", encoding="utf-8")
    candidates = tmp_path / "candidates.json"
    candidates.write_text(json.dumps(scan_project(source, sast_only=True)), encoding="utf-8")
    output = tmp_path / "plans.json"
    assert (
        main(
            [
                "run",
                "--candidates",
                str(candidates),
                "--project",
                str(source),
                "--output",
                str(output),
                "--provider",
                "mock",
            ]
        )
        == 0
    )
    report = PlanEnvelope.model_validate_json(output.read_text(encoding="utf-8"))
    assert report.source_scan["schema_version"] == "2.0"
    assert report.plans
    assert all(plan.execution_status == "not_executed" for plan in report.plans)
    assert all(plan.readiness != "ready" for plan in report.plans)
    write_plans(run_pipeline(candidates, source, MockProvider()), output)
    assert PlanEnvelope.model_validate_json(output.read_text(encoding="utf-8")) == report


def test_ml_only_has_no_invented_cwe(tmp_path: Path) -> None:
    """A binary ML candidate remains unsupported without invented CWE or route."""
    report = _envelope()
    item = report["candidates"][0]
    item["anchor"]["granularity"] = "method"
    item["cwe_hypotheses"] = []
    item["signals"][0]["kind"] = "ml"
    item["evidence"] = []
    item["paths"] = []
    (tmp_path / "a.php").write_text("<?php function a() {}", encoding="utf-8")
    source = tmp_path / "candidates.json"
    source.write_text(json.dumps(report), encoding="utf-8")
    plan = run_pipeline(source, tmp_path, MockProvider()).plans[0]
    assert plan.readiness == "unsupported"
    assert plan.hypothesized_cwes == []
    assert plan.target.route is None


def test_java_candidate_pipeline(tmp_path: Path) -> None:
    """Process a Java candidate with complete path and entry context into ready status."""
    (tmp_path / "SearchController.java").write_text(
        "class SearchController {\n  void run(String q) { stmt.executeQuery(q); }\n}\n",
        encoding="utf-8",
    )
    report = _envelope()
    item = report["candidates"][0]
    item["language"] = "java"
    item["analysis_status"] = "suspected"
    item["anchor"] = {
        "file_path": "SearchController.java",
        "start_line": 2,
        "end_line": 2,
        "granularity": "sink",
    }
    item["evidence"] = [
        {"kind": "source", "file_path": "SearchController.java", "line": 2},
        {"kind": "sink", "file_path": "SearchController.java", "line": 2},
    ]
    item["paths"] = [
        {"steps": [{"file_path": "SearchController.java", "line": 2}], "complete": True}
    ]
    item["entry_context"] = {
        "method": "GET",
        "route": "/search",
        "parameter": "q",
        "basis": "Spring @GetMapping",
    }
    source = tmp_path / "candidates.json"
    source.write_text(json.dumps(report), encoding="utf-8")
    plan = run_pipeline(source, tmp_path, MockProvider()).plans[0]
    assert plan.language == "java"
    assert plan.readiness == "ready"
    assert plan.execution_status == "not_executed"


def test_exploratory_end_to_end_preserves_cases_as_needs_context(tmp_path: Path) -> None:
    """Exploratory AI hypothesis flows end-to-end as needs_context with test cases."""
    (tmp_path / "a.php").write_text("<?php\necho $_GET['q'];", encoding="utf-8")
    report = _envelope()
    item = report["candidates"][0]
    item["cwe_hypotheses"] = []
    item["evidence"] = [{"kind": "sink", "file_path": "a.php", "line": 2}]
    item["entry_context"] = {
        "method": "GET",
        "route": "/find",
        "parameter": "q",
        "basis": "fixture",
    }
    source = tmp_path / "candidates.json"
    source.write_text(json.dumps(report), encoding="utf-8")
    provider = MockProvider(
        {
            "ReasoningResult": {
                "summary": "Exploratory XSS review required; no runtime verification performed",
                "observed_facts": ["sink at ev-001"],
                "supporting_evidence_ids": ["ev-001"],
                "hypotheses": [{"cwe": "CWE-79", "origin": "ai"}],
                "assumptions": [],
                "uncertainties": ["Exploratory hypothesis only"],
                "missing_context": [],
                "disposition": "uncertain",
            }
        }
    )
    plan = run_pipeline(source, tmp_path, provider, exploratory=True).plans[0]
    assert plan.readiness == "needs_context"
    assert len(plan.test_cases) == 2
    assert plan.hypothesized_cwes[0].origin == "ai"


def test_per_candidate_fault_isolation_in_batch(tmp_path: Path) -> None:
    """A malformed evidence item in one candidate does not abort valid siblings."""
    (tmp_path / "a.php").write_text("<?php echo $x;", encoding="utf-8")
    report = _envelope()
    bad_candidate = json.loads(json.dumps(report["candidates"][0]))
    bad_candidate["id"] = "CAND-0000000000000001"
    bad_candidate["evidence"] = [{"kind": "sink", "file_path": "a.php", "line": "not-an-int"}]
    report["candidates"].append(bad_candidate)
    source = tmp_path / "candidates.json"
    source.write_text(json.dumps(report), encoding="utf-8")

    result = run_pipeline(source, tmp_path, MockProvider())
    plans_by_id = {plan.candidate_id: plan for plan in result.plans}
    assert len(plans_by_id) == 2
    assert plans_by_id["CAND-0000000000000001"].readiness == "unsupported"
    assert plans_by_id["CAND-0123456789ABCDEF"].readiness == "needs_context"
    assert any("CAND-0000000000000001" in diag for diag in result.diagnostics)
