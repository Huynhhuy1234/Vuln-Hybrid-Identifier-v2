"""Extensible CWE-to-rule lookup with built-in PHP/WordPress CWE verifiers."""

from __future__ import annotations

from collections.abc import Callable

from module_verification.verification import (
    authz,
    command_injection,
    deserialization,
    open_redirect,
    path_traversal,
    sql_injection,
    ssrf,
    xss,
)
from module_verification.verification.base import RuleAssessment, RuleContext

RuleFn = Callable[[RuleContext], RuleAssessment]

RULES: dict[str, RuleFn] = {
    "CWE-89": sql_injection.assess,
    "CWE-79": xss.assess,
    "CWE-78": command_injection.assess,
    "CWE-22": path_traversal.assess,
    "CWE-502": deserialization.assess,
    "CWE-918": ssrf.assess,
    "CWE-601": open_redirect.assess,
    "CWE-862": authz.assess,
}


def register_rule(cwe_id: str, rule: RuleFn) -> None:
    """Register or override a deterministic verifier rule for a CWE family."""
    if not cwe_id.startswith("CWE-") or not cwe_id[4:].isdigit():
        raise ValueError(f"Invalid CWE identifier: {cwe_id!r}")
    RULES[cwe_id] = rule


def list_supported_cwes() -> tuple[str, ...]:
    """Return all currently registered CWE verifier identifiers in deterministic order."""
    return tuple(sorted(RULES))
