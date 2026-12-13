"""Fail closed on malformed or oversized generated tests."""

from __future__ import annotations

import re

from module_ai_agent.schemas import TestPlan
from module_sandbox.config.settings import Settings
from module_sandbox.sandbox.lab_registry import LabConfig
from module_sandbox.validation.target_policy import validate_target

UNSAFE_INPUT = re.compile(
    r"(?i)(https?://|\b(?:curl|wget|powershell)\b|\brm\s+-rf\b|"
    r"\b(?:drop|truncate)\s+table\b)"
)


def admit_plan(plan: TestPlan, lab: LabConfig, settings: Settings) -> str | None:
    """Return a reason code for any plan that cannot be safely executed.

    Args:
        plan: Actual Module 2 plan.
        lab: Trusted lab configuration.
        settings: Resource limits.

    """
    if plan.readiness != "ready":
        return plan.readiness
    if plan.execution_status != "not_executed":
        return "already_executed"
    if not all((plan.target.method, plan.target.route, plan.target.parameter)):
        return "missing_target_or_test_fields"
    try:
        validate_target(plan.target.method, plan.target.route, lab)
    except ValueError as exc:
        return str(exc)
    if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,63}", plan.target.parameter):
        return "invalid_parameter"
    if (
        len(plan.test_cases) < 2
        or plan.test_cases[0].kind != "baseline"
        or any(case.kind != "security_probe" for case in plan.test_cases[1:])
    ):
        return "missing_target_or_test_fields"
    known = {item.evidence_id for item in plan.evidence_catalog}
    for case in plan.test_cases:
        if set(case.input) != {plan.target.parameter} or not set(case.evidence_ids) <= known:
            return "invalid_test_fields"
        value = case.input[plan.target.parameter]
        if UNSAFE_INPUT.search(value) or len(value.encode("utf-8")) > settings.max_request_bytes:
            return "unsafe_or_oversized_input"
    return None
