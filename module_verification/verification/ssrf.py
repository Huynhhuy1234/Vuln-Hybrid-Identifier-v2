"""CWE-918 (Server-Side Request Forgery) proof policy."""

from __future__ import annotations

import re

from module_verification.verification.base import RuleAssessment, RuleContext, build_assessment

_SSRF_SIGNAL = re.compile(
    r"(?i)(curl error|wp_http|failed to connect|could not resolve host|connection refused|169\.254\.169\.254)"
)


def assess(context: RuleContext) -> RuleAssessment:
    """Treat outbound HTTP error text and deltas as weak; require trusted SSRF oracle."""
    signals = []
    if context.comparison.status_changed:
        signals.append("http_status_changed")
    if context.comparison.body_hash_changed:
        signals.append("response_hash_changed")
    text = " ".join((context.probe.response_excerpt or "", *context.probe.log_excerpts))
    if _SSRF_SIGNAL.search(text):
        signals.append("ssrf_error_text")
    return build_assessment(context, "ssrf_marker", tuple(signals))
