"""CWE-601 (Open Redirect) proof policy."""

from __future__ import annotations

from module_verification.verification.base import RuleAssessment, RuleContext, build_assessment


def assess(context: RuleContext) -> RuleAssessment:
    """Treat 3xx redirect status changes as weak; require trusted redirect oracle."""
    signals = []
    if context.probe.status_code is not None and 300 <= context.probe.status_code < 400:
        signals.append("http_redirect_status")
    if context.comparison.status_changed:
        signals.append("http_status_changed")
    if context.comparison.body_hash_changed:
        signals.append("response_hash_changed")
    return build_assessment(context, "redirect_marker", tuple(signals))
