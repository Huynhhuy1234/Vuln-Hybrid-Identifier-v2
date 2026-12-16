"""Build a stable, bounded task schedule."""

from __future__ import annotations

from module_ai_agent.schemas import PlanEnvelope
from module_sandbox.config.settings import Settings
from module_sandbox.input.plan_adapter import ExecutionTask, adapt_plan
from module_sandbox.sandbox.lab_registry import LabConfig
from module_sandbox.validation.admission import admit_plan


def schedule(
    plans: PlanEnvelope,
    lab: LabConfig,
    settings: Settings,
) -> tuple[list[ExecutionTask], dict[str, str]]:
    """Return admitted tasks and per-plan skip or block reasons.

    Args:
        plans: Validated input envelope.
        lab: Trusted lab configuration.
        settings: Run budget.

    """
    tasks: list[ExecutionTask] = []
    rejected: dict[str, str] = {}
    for plan in plans.plans:
        reason = admit_plan(plan, lab, settings)
        if reason:
            rejected[plan.plan_id] = reason
            continue
        planned = adapt_plan(plan, len(tasks))
        if len(tasks) + len(planned) > settings.max_tests:
            rejected[plan.plan_id] = "test_budget_exceeded"
            continue
        tasks.extend(planned)
    return tasks, rejected
