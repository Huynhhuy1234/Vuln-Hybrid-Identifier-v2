"""Descriptive counts without accuracy or false-positive claims."""

from __future__ import annotations

from collections import Counter

from module_verification.schemas.contracts import VerdictCounts, VerificationReport, VerifiedFinding


def verdict_counts(findings: list[VerifiedFinding]) -> VerdictCounts:
    """Count final verdicts exactly once per candidate."""
    counts = Counter(item.verdict for item in findings)
    return VerdictCounts(**{name: counts[name] for name in VerdictCounts.model_fields})


def descriptive_counts(report: VerificationReport) -> dict[str, dict[str, int]]:
    """Count findings by CWE and missing proof requirement."""
    by_cwe = Counter(item.cwe_id or "unknown" for item in report.findings)
    missing = Counter(value for item in report.findings for value in item.missing_requirements)
    return {
        "by_cwe": dict(sorted(by_cwe.items())),
        "missing_requirements": dict(sorted(missing.items())),
    }
