"""CWE-89 proof policy."""

from __future__ import annotations

import re

from module_verification.verification.base import RuleAssessment, RuleContext, build_assessment

_SQL_ERROR = re.compile(r"(?i)(sql syntax|database error|sqlite|syntax error near|pdoexception)")


def assess(context: RuleContext) -> RuleAssessment:
    """Treat SQL errors and HTTP changes as weak, never as query proof."""
    signals = []
    if context.probe.status_code is not None and context.probe.status_code >= 500:
        signals.append("http_server_error")
    if context.comparison.status_changed:
        signals.append("http_status_changed")
    if context.comparison.body_hash_changed:
        signals.append("response_hash_changed")
    text = " ".join((context.probe.response_excerpt or "", *context.probe.log_excerpts))
    if _SQL_ERROR.search(text):
        signals.append("sql_error_text")
    return build_assessment(context, "sql_semantics", tuple(signals))
