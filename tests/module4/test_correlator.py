"""Exact correlation tests."""

import json
from pathlib import Path

from module_verification.input.correlator import correlate
from module_verification.input.loader import load_inputs
from module_verification.validation.integrity import validate_integrity


def test_exact_join(upstream: tuple[Path, Path, Path]) -> None:
    """Preserve plan and test IDs without joining on route or position."""
    inputs = load_inputs(*upstream)
    validate_integrity(inputs)
    finding = correlate(inputs)[0]
    assert finding.plan is not None
    assert finding.plan.plan_id == "PLAN-0000000000000001"
    assert [item.test_id for item in finding.records] == ["TEST-001", "TEST-002"]


def test_sorted_candidates_and_no_fallback_join(upstream: tuple[Path, Path, Path]) -> None:
    """Do not match an unplanned candidate by shared route or CWE, and sort by candidate ID."""
    candidate_doc = json.loads(upstream[0].read_text(encoding="utf-8"))
    unplanned = dict(candidate_doc["candidates"][0])
    unplanned["id"] = "CAND-0000000000000000"
    candidate_doc["candidates"].append(unplanned)
    upstream[0].write_text(json.dumps(candidate_doc), encoding="utf-8")
    inputs = load_inputs(*upstream)
    validate_integrity(inputs)
    correlated = correlate(inputs)
    assert [item.candidate.id for item in correlated] == [
        "CAND-0000000000000000",
        "CAND-0000000000000001",
    ]
    assert correlated[0].plan is None
    assert correlated[0].records == ()
    assert correlated[1].plan is not None
