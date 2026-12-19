"""Deterministic verdict priority tests."""

import pytest

from module_verification.core.decision_engine import decide
from module_verification.evidence.comparator import Comparison
from module_verification.verification.base import RuleAssessment

COMPARABLE = Comparison(True, False, False, 0.0, ())
TRUNCATED = Comparison(False, None, None, None, ("truncated_capture",))
QUIET = RuleAssessment((), False, ("trusted_sql_semantics_oracle",), ())
WEAK = RuleAssessment(("sql_error_text",), False, ("trusted_sql_semantics_oracle",), ())
CONTRADICTING = RuleAssessment(
    (), False, ("trusted_sql_semantics_oracle",), ("oracle_invalid_or_unlinked",)
)
STRONG = RuleAssessment((), True, (), ())


@pytest.mark.parametrize(
    ("updates", "expected"),
    [
        ({"runtime_record_error": True}, "error"),
        ({"has_plan": False}, "not_tested"),
        ({"readiness": "needs_context"}, "not_tested"),
        ({"probe_status": "skipped"}, "not_tested"),
        ({"probe_status": "blocked"}, "not_tested"),
        ({"probe_status": "failed"}, "inconclusive"),
        ({"probe_status": "failed", "probe_transport_error": False}, "error"),
        ({"baseline_status": None}, "inconclusive"),
        ({"comparison": TRUNCATED}, "inconclusive"),
        ({"cwe_status": "ambiguous", "assessment": None}, "inconclusive"),
        ({"cwe_status": "missing", "assessment": None}, "inconclusive"),
        ({"cwe_status": "unsupported", "assessment": None}, "inconclusive"),
        ({"assessment": None}, "inconclusive"),
        ({"assessment": CONTRADICTING}, "inconclusive"),
        ({"assessment": WEAK}, "inconclusive"),
        ({"assessment": STRONG}, "inconclusive"),
        ({"assessment": STRONG, "provenance": "real_lab"}, "verified"),
        ({}, "not_reproduced"),
    ],
)
def test_verdict_priority(updates: dict[str, object], expected: str) -> None:
    """Cover all five verdicts and prevent oracle promotion on unknown provenance."""
    options: dict[str, object] = {
        "has_plan": True,
        "readiness": "ready",
        "baseline_status": "completed",
        "probe_status": "completed",
        "comparison": COMPARABLE,
        "assessment": QUIET,
        "provenance": "unknown",
    }
    options.update(updates)
    assert decide(**options).verdict == expected


def test_ambiguous_cwe_does_not_mask_higher_priority_defects() -> None:
    """Runtime errors, incomplete baselines and truncation take precedence over CWE ambiguity."""
    error_decision = decide(
        has_plan=True,
        readiness="ready",
        baseline_status="failed",
        probe_status="completed",
        comparison=TRUNCATED,
        assessment=None,
        provenance="unknown",
        runtime_record_error=True,
        cwe_status="ambiguous",
    )
    assert error_decision.verdict == "error"
    assert error_decision.reasons == ("runtime_record_error",)

    baseline_decision = decide(
        has_plan=True,
        readiness="ready",
        baseline_status="failed",
        probe_status="completed",
        comparison=TRUNCATED,
        assessment=None,
        provenance="unknown",
        cwe_status="ambiguous",
    )
    assert baseline_decision.verdict == "inconclusive"
    assert baseline_decision.reasons == ("baseline_not_completed",)

    truncated_decision = decide(
        has_plan=True,
        readiness="ready",
        baseline_status="completed",
        probe_status="completed",
        comparison=TRUNCATED,
        assessment=None,
        provenance="unknown",
        cwe_status="ambiguous",
    )
    assert truncated_decision.verdict == "inconclusive"
    assert truncated_decision.reasons == ("truncated_capture",)
