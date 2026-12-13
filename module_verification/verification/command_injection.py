"""CWE-78 proof policy."""

from __future__ import annotations

import re

from module_verification.verification.base import RuleAssessment, RuleContext, build_assessment

_SHELL_ERROR = re.compile(r"(?i)(shell error|command not found|execve|/bin/sh:|sh:\s*\d+:)")


def assess(context: RuleContext) -> RuleAssessment:
    """Treat shell text, body changes and crashes as weak without a linked process marker."""
    signals = []
    if context.probe.status_code is not None and context.probe.status_code >= 500:
        signals.append("http_server_error")
    if context.comparison.status_changed:
        signals.append("http_status_changed")
    if context.comparison.body_hash_changed:
        signals.append("response_hash_changed")
    text = " ".join((context.probe.response_excerpt or "", *context.probe.log_excerpts))
    if _SHELL_ERROR.search(text):
        signals.append("shell_log_text")
    return build_assessment(context, "process_marker", tuple(signals))
