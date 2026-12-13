"""CWE-22 proof policy."""

from __future__ import annotations

from module_verification.verification.base import RuleAssessment, RuleContext, build_assessment


def assess(context: RuleContext) -> RuleAssessment:
    """Require a lab canary, not just a changed response or HTTP 200."""
    signals = []
    if context.comparison.status_changed:
        signals.append("http_status_changed")
    if context.comparison.body_hash_changed:
        signals.append("response_hash_changed")
    return build_assessment(context, "file_canary", tuple(signals))
