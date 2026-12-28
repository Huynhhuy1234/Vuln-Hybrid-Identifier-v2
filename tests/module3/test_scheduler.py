"""Bounded schedule tests."""

from pathlib import Path

from module_sandbox.config.settings import Settings
from module_sandbox.core.scheduler import schedule
from module_sandbox.input.plan_loader import load_plans
from module_sandbox.sandbox.lab_registry import get_lab


def test_stable_schedule_and_budget() -> None:
    """Tests retain original order and exceedance blocks the plan."""
    plans = load_plans(Path(__file__).parent / "fixtures" / "plan_ready.json", Settings())
    tasks, rejected = schedule(plans, get_lab("php-mini-lab"), Settings())
    assert [task.role for task in tasks] == ["baseline", "probe"]
    assert rejected == {}
    tasks, rejected = schedule(plans, get_lab("php-mini-lab"), Settings(max_tests=1))
    assert tasks == []
    assert rejected[plans.plans[0].plan_id] == "test_budget_exceeded"
