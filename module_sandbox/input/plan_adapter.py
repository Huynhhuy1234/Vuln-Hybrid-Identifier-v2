"""Map real Module 2 test cases to bounded internal HTTP tasks."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Literal

from module_ai_agent.schemas import TestPlan

TaskRole = Literal["setup", "baseline", "probe"]
HttpMethod = Literal["GET", "POST"]


@dataclass(frozen=True)
class ExecutionTask:
    """One deterministic baseline or probe derived from Module 2 data."""

    plan_id: str
    candidate_id: str
    test_id: str
    role: TaskRole
    method: HttpMethod
    path: str
    parameter: str
    value: str
    dependencies: tuple[str, ...]
    source_evidence_ids: tuple[str, ...]
    sequence_index: int


def adapt_plan(plan: TestPlan, start_index: int = 0) -> list[ExecutionTask]:
    """Preserve Module 2 test order and attach baseline dependency.

    Args:
        plan: Admitted real Module 2 plan.
        start_index: First sequence number for this plan.

    Raises:
        ValueError: Mandatory target or test case fields are missing or malformed.

    """
    target = plan.target
    if not all((target.method, target.route, target.parameter)):
        raise ValueError("missing_target_or_test_fields")
    assert target.method is not None and target.route is not None and target.parameter is not None
    method_upper = target.method.upper()
    if method_upper not in {"GET", "POST"}:
        raise ValueError("unsupported_method")
    method: HttpMethod = "GET" if method_upper == "GET" else "POST"
    if (
        len(plan.test_cases) < 2
        or plan.test_cases[0].kind != "baseline"
        or any(case.kind != "security_probe" for case in plan.test_cases[1:])
    ):
        raise ValueError("missing_target_or_test_fields")
    tasks: list[ExecutionTask] = []
    baseline_id = plan.test_cases[0].test_id
    for index, case in enumerate(plan.test_cases):
        if target.parameter not in case.input:
            raise ValueError("invalid_test_fields")
        role: TaskRole = "baseline" if case.kind == "baseline" else "probe"
        tasks.append(
            ExecutionTask(
                plan.plan_id,
                plan.candidate_id,
                case.test_id,
                role,
                method,
                target.route,
                target.parameter,
                case.input[target.parameter],
                () if index == 0 else (baseline_id,),
                tuple(case.evidence_ids),
                start_index + index,
            )
        )
    return tasks
