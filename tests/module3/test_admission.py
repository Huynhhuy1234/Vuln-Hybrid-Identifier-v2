"""Admission policy tests."""

from pathlib import Path

import pytest

from module_ai_agent.schemas import TestCase
from module_sandbox.config.settings import Settings
from module_sandbox.input.plan_loader import load_plans
from module_sandbox.sandbox.lab_registry import get_lab
from module_sandbox.validation.admission import admit_plan

FIXTURES = Path(__file__).parent / "fixtures"


@pytest.mark.parametrize(
    ("name", "reason"),
    [
        ("plan_ready.json", None),
        ("plan_needs_context.json", "needs_context"),
        ("plan_unsupported.json", "unsupported"),
    ],
)
def test_readiness(name: str, reason: str | None) -> None:
    """Only ready plans can be admitted."""
    plan = load_plans(FIXTURES / name, Settings()).plans[0]
    assert admit_plan(plan, get_lab("php-mini-lab"), Settings()) == reason


@pytest.mark.parametrize(
    "route",
    ["http://evil/x", "//evil/x", "/../index.php", "/%2e%2e/index.php", "/other"],
)
def test_unsafe_route(route: str) -> None:
    """Generated routes cannot escape the lab allowlist."""
    plan = load_plans(FIXTURES / "plan_ready.json", Settings()).plans[0]
    plan.target.route = route
    assert admit_plan(plan, get_lab("php-mini-lab"), Settings()) is not None


def test_unsafe_payload() -> None:
    """The intake rechecks generated values independently of Module 2."""
    plan = load_plans(FIXTURES / "plan_ready.json", Settings()).plans[0]
    plan.test_cases[1].input["id"] = "http://metadata.local/"
    assert admit_plan(plan, get_lab("php-mini-lab"), Settings()) == "unsafe_or_oversized_input"


@pytest.mark.parametrize(
    "payload",
    [
        "DELETE FROM users;",
        "ALTER TABLE users ADD x INT",
        "1 INTO OUTFILE '/tmp/pwn'",
        "EXEC xp_cmdshell 'whoami'",
        "cmd /c dir",
        "pwsh -c whoami",
        "nc 127.0.0.1 4444",
        "ftp://evil.invalid/a",
        "1; DR/**/OP TABLE users",
        "1; DELETE/**/FROM users",
    ],
)
def test_expanded_unsafe_inputs_blocked(payload: str) -> None:
    """M3 admission blocks destructive/exfil payloads and SQL comment obfuscation."""
    plan = load_plans(FIXTURES / "plan_ready.json", Settings()).plans[0]
    plan.test_cases[1].input["id"] = payload
    assert admit_plan(plan, get_lab("php-mini-lab"), Settings()) == "unsafe_or_oversized_input"


def test_request_byte_budget_is_single_source_of_truth() -> None:
    """Inputs between 129 and 1024 UTF-8 bytes pass; >1024 bytes fail closed."""
    lab = get_lab("php-mini-lab")
    settings = Settings()
    plan = load_plans(FIXTURES / "plan_ready.json", settings).plans[0]
    plan.test_cases[1].input["id"] = "a" * 512
    assert admit_plan(plan, lab, settings) is None
    plan.test_cases[1].input["id"] = "a" * 1024
    assert admit_plan(plan, lab, settings) is None
    plan.test_cases[1].input["id"] = "a" * 1025
    assert admit_plan(plan, lab, settings) == "unsafe_or_oversized_input"


def test_multi_probe_and_already_executed_plans() -> None:
    """One baseline with multiple probes passes; already executed plans are blocked."""
    lab = get_lab("php-mini-lab")
    settings = Settings()
    plan = load_plans(FIXTURES / "plan_ready.json", settings).plans[0]
    plan.test_cases.append(
        TestCase(
            test_id="TEST-003",
            kind="security_probe",
            input={"id": "<probe2>"},
            expected_observation="Second probe",
            evidence_ids=["ev-sink"],
        )
    )
    assert admit_plan(plan, lab, settings) is None
    plan.execution_status = "executed"  # type: ignore[assignment]
    assert admit_plan(plan, lab, settings) == "already_executed"


def test_multi_parameter_and_setup_prerequisite_admission() -> None:
    """Auxiliary parameters (e.g. action) are validated against UNSAFE_INPUT and total bytes."""
    lab = get_lab("wp-plugin-lab")
    settings = Settings()
    plan = load_plans(FIXTURES / "plan_ready.json", settings).plans[0]
    plan.target.route = "/wp-admin/admin-ajax.php"
    plan.test_cases[0].input = {"action": "collaps_cat", "id": "1"}
    plan.test_cases[1].input = {"action": "collaps_cat", "id": "1' OR '1'='1"}
    assert admit_plan(plan, lab, settings) is None

    # Unsafe value in auxiliary parameter is rejected.
    plan.test_cases[1].input["action"] = "curl http://evil.invalid"
    assert admit_plan(plan, lab, settings) == "unsafe_or_oversized_input"

    # Total bytes across all parameters exceeding max_request_bytes is rejected.
    plan.test_cases[1].input = {"action": "a" * 600, "id": "b" * 500}
    assert admit_plan(plan, lab, settings) == "unsafe_or_oversized_input"

    # Valid HTTP_SETUP passes; UNSATISFIED prerequisite is flagged explicitly.
    plan.test_cases[1].input = {"action": "collaps_cat", "id": "1"}
    plan.prerequisites = ["HTTP_SETUP:GET / cat=1"]
    assert admit_plan(plan, lab, settings) is None
    plan.prerequisites = ["UNSATISFIED: admin login required"]
    assert admit_plan(plan, lab, settings) == "prerequisite_unsatisfied"
