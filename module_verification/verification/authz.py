"""CWE-862 (Missing Authorization) proof policy."""

from __future__ import annotations

from module_verification.verification.base import RuleAssessment, RuleContext, build_assessment


def assess(context: RuleContext) -> RuleAssessment:
    """Treat HTTP status/body changes on unauthenticated probes as weak; require trusted authz oracle."""
    signals = []
    if context.probe.status_code is not None and 200 <= context.probe.status_code < 300:
        signals.append("http_2xx_response")
    if context.comparison.status_changed:
        signals.append("http_status_changed")
    if context.comparison.body_hash_changed:
        signals.append("response_hash_changed")
    return build_assessment(context, "authz_marker", tuple(signals))
