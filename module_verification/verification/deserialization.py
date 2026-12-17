"""CWE-502 (Deserialization / PHP Object Injection) proof policy."""

from __future__ import annotations

import re

from module_verification.verification.base import RuleAssessment, RuleContext, build_assessment

_DESER_ERROR = re.compile(
    r"(?i)(unserialize\(\)|__wakeup|__destruct|__toString|error at offset \d+ of \d+ bytes|incomplete_class)"
)


def assess(context: RuleContext) -> RuleAssessment:
    """Treat unserialize warnings and HTTP deltas as weak; require trusted deserialization oracle."""
    signals = []
    if context.probe.status_code is not None and context.probe.status_code >= 500:
        signals.append("http_server_error")
    if context.comparison.status_changed:
        signals.append("http_status_changed")
    if context.comparison.body_hash_changed:
        signals.append("response_hash_changed")
    text = " ".join((context.probe.response_excerpt or "", *context.probe.log_excerpts))
    if _DESER_ERROR.search(text):
        signals.append("deserialization_error_text")
    return build_assessment(context, "deserialization_marker", tuple(signals))
