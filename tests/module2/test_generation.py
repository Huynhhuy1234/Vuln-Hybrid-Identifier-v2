"""Generation behavior for four supported CWEs, deterministic IDs, and exploratory flow."""

from pathlib import Path

import pytest

from module_ai_agent.agents.generation import generate
from module_ai_agent.agents.reasoning import reason
from module_ai_agent.input.intake import SourceReader, build_context
from module_ai_agent.llm.providers import MockProvider, ProviderError
from module_ai_agent.schemas import CandidateEnvelope
from tests.module2.test_contracts import _envelope


@pytest.mark.parametrize("cwe", ["CWE-79", "CWE-89", "CWE-78", "CWE-22"])
def test_supported_cwe_cases(tmp_path: Path, cwe: str) -> None:
    """Each supported CWE gets deterministic IDs and a baseline followed by a safe probe."""
    (tmp_path / "a.php").write_text("<?php echo $x;", encoding="utf-8")
    report = _envelope()
    item = report["candidates"][0]
    item["cwe_hypotheses"][0]["cwe"] = cwe
    item["entry_context"] = {"method": "GET", "route": "/demo", "parameter": "x"}
    context = build_context(
        CandidateEnvelope.model_validate(report).candidates[0], SourceReader(tmp_path)
    )
    draft = generate(context, reason(context, MockProvider()), MockProvider())
    assert [case.test_id for case in draft.test_cases] == ["TEST-001", "TEST-002"]
    assert [case.kind for case in draft.test_cases] == ["baseline", "security_probe"]
    assert all(set(case.input) == {"x"} for case in draft.test_cases)


def test_unknown_route_and_parameter(tmp_path: Path) -> None:
    """Missing entry context yields no fabricated target or cases."""
    (tmp_path / "a.php").write_text("<?php echo $x;", encoding="utf-8")
    context = build_context(
        CandidateEnvelope.model_validate(_envelope()).candidates[0], SourceReader(tmp_path)
    )
    draft = generate(context, reason(context, MockProvider()), MockProvider())
    assert draft.target.route is None
    assert draft.test_cases == []
    assert draft.diagnostics


def test_duplicate_parameter_inputs_rejected(tmp_path: Path) -> None:
    """Duplicate parameter names in LLMTestCase.inputs raise ProviderError."""
    (tmp_path / "a.php").write_text("<?php echo $x;", encoding="utf-8")
    report = _envelope()
    report["candidates"][0]["entry_context"] = {
        "method": "GET",
        "route": "/demo",
        "parameter": "x",
    }
    context = build_context(
        CandidateEnvelope.model_validate(report).candidates[0], SourceReader(tmp_path)
    )
    analysis = reason(context, MockProvider())
    dup_draft = {
        "target": {"method": "GET", "route": "/demo", "parameter": "x"},
        "prerequisites": [],
        "test_cases": [
            {
                "kind": "baseline",
                "inputs": [{"name": "x", "value": "1"}, {"name": "x", "value": "2"}],
                "expected_observation": "Baseline",
                "evidence_ids": ["ev-001"],
            }
        ],
        "diagnostics": [],
    }
    with pytest.raises(ProviderError, match="Duplicate parameter"):
        generate(context, analysis, MockProvider({"LLMGenerationDraft": dup_draft}))
