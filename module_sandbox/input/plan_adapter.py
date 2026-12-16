"""Map real Module 2 test cases to bounded internal HTTP tasks."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Literal
from urllib.parse import parse_qsl

from module_ai_agent.schemas import TestPlan

TaskRole = Literal["setup", "baseline", "probe"]
HttpMethod = Literal["GET", "POST"]

_HTTP_SETUP_PREFIX = "http_setup:"
_BLOCKING_PREREQ_PREFIXES = ("unsatisfied:", "manual:")


@dataclass(frozen=True)
class SetupSpec:
    """Structured HTTP setup directive parsed from a plan prerequisite."""

    method: HttpMethod
    route: str
    parameter: str
    value: str
    inputs: tuple[tuple[str, str], ...]


def is_blocking_prerequisite(text: str) -> bool:
    """Return True when a prerequisite explicitly marks an unmet manual/auth dependency."""
    lowered = text.strip().lower()
    return any(lowered.startswith(prefix) for prefix in _BLOCKING_PREREQ_PREFIXES)


def parse_http_setup(text: str) -> SetupSpec | None:
    """Parse an optional ``HTTP_SETUP:<METHOD> <ROUTE> [k=v&...]`` prerequisite.

    Returns ``None`` for informational prerequisites that do not declare an HTTP setup step.
    Raises ``ValueError`` when an ``HTTP_SETUP:`` directive is malformed.
    """
    stripped = text.strip()
    if not stripped.lower().startswith(_HTTP_SETUP_PREFIX):
        return None
    body = stripped[len(_HTTP_SETUP_PREFIX) :].strip()
    parts = body.split()
    if len(parts) not in {2, 3}:
        raise ValueError("invalid_setup_prerequisite")
    method_upper = parts[0].upper()
    if method_upper not in {"GET", "POST"}:
        raise ValueError("unsupported_method")
    method: HttpMethod = "GET" if method_upper == "GET" else "POST"
    route = parts[1]
    pairs: list[tuple[str, str]] = []
    if len(parts) == 3:
        pairs = parse_qsl(parts[2], keep_blank_values=True, strict_parsing=True)
        if not pairs:
            raise ValueError("invalid_setup_prerequisite")
    if pairs:
        primary_param, primary_value = pairs[0]
        inputs = tuple(pairs)
    else:
        primary_param, primary_value = "_setup", "1"
        inputs = ()
    return SetupSpec(
        method=method,
        route=route,
        parameter=primary_param,
        value=primary_value,
        inputs=inputs,
    )


@dataclass(frozen=True)
class ExecutionTask:
    """One deterministic setup, baseline, or probe derived from Module 2 data."""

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
    inputs: tuple[tuple[str, str], ...] = ()


def adapt_plan(plan: TestPlan, start_index: int = 0) -> list[ExecutionTask]:
    """Preserve Module 2 test order and chain setup -> baseline -> probe dependencies.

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
    prev_setup_id: str | None = None
    setup_idx = 0
    for raw_prereq in plan.prerequisites:
        if is_blocking_prerequisite(raw_prereq):
            raise ValueError("prerequisite_unsatisfied")
        spec = parse_http_setup(raw_prereq)
        if spec is None:
            continue
        setup_idx += 1
        setup_id = f"SETUP-{setup_idx:03d}"
        tasks.append(
            ExecutionTask(
                plan_id=plan.plan_id,
                candidate_id=plan.candidate_id,
                test_id=setup_id,
                role="setup",
                method=spec.method,
                path=spec.route,
                parameter=spec.parameter,
                value=spec.value,
                dependencies=(prev_setup_id,) if prev_setup_id is not None else (),
                source_evidence_ids=(),
                sequence_index=start_index + len(tasks),
                inputs=spec.inputs,
            )
        )
        prev_setup_id = setup_id

    baseline_id = plan.test_cases[0].test_id
    for index, case in enumerate(plan.test_cases):
        if target.parameter not in case.input:
            raise ValueError("invalid_test_fields")
        role: TaskRole = "baseline" if case.kind == "baseline" else "probe"
        if index == 0:
            deps = (prev_setup_id,) if prev_setup_id is not None else ()
        else:
            deps = (baseline_id,)
        ordered_inputs = tuple(case.input.items())
        tasks.append(
            ExecutionTask(
                plan_id=plan.plan_id,
                candidate_id=plan.candidate_id,
                test_id=case.test_id,
                role=role,
                method=method,
                path=target.route,
                parameter=target.parameter,
                value=case.input[target.parameter],
                dependencies=deps,
                source_evidence_ids=tuple(case.evidence_ids),
                sequence_index=start_index + len(tasks),
                inputs=ordered_inputs,
            )
        )
    return tasks
