"""CWE-79 proof policy."""

from __future__ import annotations

import re

from module_verification.verification.base import RuleAssessment, RuleContext, build_assessment

_SCRIPT_SHAPE = re.compile(r"(?i)(<script\b|&lt;script\b|onerror\s*=|javascript:)")


def assess(context: RuleContext) -> RuleAssessment:
    """Keep reflected markup separate from actual browser execution."""
    signals = []
    if context.comparison.status_changed:
        signals.append("http_status_changed")
    if context.comparison.body_hash_changed:
        signals.append("response_hash_changed")
    if _SCRIPT_SHAPE.search(context.probe.response_excerpt or ""):
        signals.append("script_shaped_response")
    return build_assessment(context, "browser_marker", tuple(signals))
