"""CWE-to-rule lookup with no dynamic imports."""

from __future__ import annotations

from collections.abc import Callable

from module_verification.verification import command_injection, path_traversal, sql_injection, xss
from module_verification.verification.base import RuleAssessment, RuleContext

RULES: dict[str, Callable[[RuleContext], RuleAssessment]] = {
    "CWE-89": sql_injection.assess,
    "CWE-79": xss.assess,
    "CWE-78": command_injection.assess,
    "CWE-22": path_traversal.assess,
}
