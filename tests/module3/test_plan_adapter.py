"""Real field mapping and defensive adapter tests."""

from pathlib import Path

import pytest

from module_ai_agent.schemas import TestCase
from module_sandbox.config.settings import Settings
from module_sandbox.input.plan_adapter import adapt_plan
from module_sandbox.input.plan_loader import load_plans

READY_PATH = Path(__file__).parent / "fixtures" / "plan_ready.json"


def test_order_and_provenance() -> None:
    """Baseline precedes dependent probes and IDs come from Module 2."""
    plan = load_plans(READY_PATH, Settings()).plans[0]
    plan.test_cases.append(
        TestCase(
            test_id="TEST-003",
            kind="security_probe",
            input={"id": "<b>2</b>"},
            expected_observation="Second probe response",
            evidence_ids=["ev-sink"],
        )
    )
    first, second, third = adapt_plan(plan)
    assert (first.test_id, second.test_id, third.test_id) == (
        "TEST-001",
        "TEST-002",
        "TEST-003",
    )
    assert (first.role, second.role, third.role) == ("baseline", "probe", "probe")
    assert second.dependencies == (first.test_id,)
    assert third.dependencies == (first.test_id,)
    assert second.source_evidence_ids == ("ev-sink",)


def test_defensive_validation_on_direct_calls() -> None:
    """Direct adapter calls raise clear ValueErrors instead of IndexError or KeyError."""
    no_route = load_plans(READY_PATH, Settings()).plans[0]
    no_route.target.route = None
    with pytest.raises(ValueError, match="missing_target_or_test_fields"):
        adapt_plan(no_route)

    bad_method = load_plans(READY_PATH, Settings()).plans[0]
    bad_method.target.method = "PUT"
    with pytest.raises(ValueError, match="unsupported_method"):
        adapt_plan(bad_method)

    empty_cases = load_plans(READY_PATH, Settings()).plans[0]
    empty_cases.test_cases = []
    with pytest.raises(ValueError, match="missing_target_or_test_fields"):
        adapt_plan(empty_cases)

    probe_first = load_plans(READY_PATH, Settings()).plans[0]
    probe_first.test_cases.reverse()
    with pytest.raises(ValueError, match="missing_target_or_test_fields"):
        adapt_plan(probe_first)

    missing_key = load_plans(READY_PATH, Settings()).plans[0]
    missing_key.test_cases[1].input = {"other": "1"}
    with pytest.raises(ValueError, match="invalid_test_fields"):
        adapt_plan(missing_key)
