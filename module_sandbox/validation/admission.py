"""Fail closed on malformed or oversized generated tests."""

from __future__ import annotations

import re

from module_ai_agent.schemas import TestPlan
from module_sandbox.config.settings import Settings
from module_sandbox.input.plan_adapter import is_blocking_prerequisite, parse_http_setup
from module_sandbox.sandbox.lab_registry import LabConfig
from module_sandbox.validation.target_policy import validate_target

_PRIMARY_PARAM_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_-]{0,47}(?:\[[A-Za-z0-9_-]{1,32}\])?")
_AUX_PARAM_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_.\-]{0,47}(?:\[[A-Za-z0-9_.\-]{1,32}\])?")

SQL_COMMENT = re.compile(r"/\*[\s\S]*?\*/")
UNSAFE_INPUT = re.compile(
    r"(?i)("
    r"\brm\s+-[a-z0-9-]*[rf]"
    r"|\bdel\s+/[a-z]*[sqf]"
    r"|\bcmd(?:\.exe)?\s+/c\b"
    r"|\bdelete\s+from\b"
    r"|\bdrop\s+(?:table|database|schema|index|view)\b"
    r"|\btruncate\s+table\b"
    r"|\balter\s+table\b"
    r"|\binto\s+(?:outfile|dumpfile)\b"
    r"|\bxp_cmdshell\b"
    r"|/dev/tcp/"
    r"|[a-z][a-z0-9+.-]*://"
    r"|\b(?:curl|wget|powershell|pwsh|iwr|invoke-webrequest|invoke-restmethod|"
    r"certutil|bitsadmin|nc|ncat|nslookup|dig)\b"
    r")"
)


def _is_unsafe_input(value: str) -> bool:
    """Detect destructive or exfiltration payloads even when obfuscated with SQL comments."""
    spaced = SQL_COMMENT.sub(" ", value)
    compact = SQL_COMMENT.sub("", value)
    return bool(UNSAFE_INPUT.search(spaced) or UNSAFE_INPUT.search(compact))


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
    if not _PRIMARY_PARAM_RE.fullmatch(plan.target.parameter):
        return "invalid_parameter"
    for raw_prereq in plan.prerequisites:
        if is_blocking_prerequisite(raw_prereq):
            return "prerequisite_unsatisfied"
        try:
            setup_spec = parse_http_setup(raw_prereq)
        except ValueError as exc:
            return str(exc)
        if setup_spec is not None:
            is_allowed_setup = (
                setup_spec.method in lab.allowed_methods
                and setup_spec.route in lab.allowed_setup_routes
            )
            if not is_allowed_setup:
                try:
                    validate_target(setup_spec.method, setup_spec.route, lab)
                except ValueError as exc:
                    return str(exc)
            setup_bytes = 0
            for key, val in setup_spec.inputs:
                if not _AUX_PARAM_RE.fullmatch(key):
                    return "invalid_parameter"
                if _is_unsafe_input(val):
                    return "unsafe_or_oversized_input"
                setup_bytes += len(val.encode("utf-8"))
            if setup_bytes > settings.max_request_bytes:
                return "unsafe_or_oversized_input"
    if (
        len(plan.test_cases) < 2
        or plan.test_cases[0].kind != "baseline"
        or any(case.kind != "security_probe" for case in plan.test_cases[1:])
    ):
        return "missing_target_or_test_fields"
    known = {item.evidence_id for item in plan.evidence_catalog}
    for case in plan.test_cases:
        if plan.target.parameter not in case.input or not set(case.evidence_ids) <= known:
            return "invalid_test_fields"
        total_bytes = 0
        for key, value in case.input.items():
            if not _AUX_PARAM_RE.fullmatch(key):
                return "invalid_parameter"
            if _is_unsafe_input(value):
                return "unsafe_or_oversized_input"
            total_bytes += len(value.encode("utf-8"))
        if total_bytes > settings.max_request_bytes:
            return "unsafe_or_oversized_input"
    return None
