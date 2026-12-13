"""Deterministic verdict policy for one correlated candidate."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Literal

from module_verification.evidence.comparator import Comparison
from module_verification.evidence.provenance import ProvenanceClass
from module_verification.schemas.contracts import Strength, Verdict
from module_verification.verification.base import RuleAssessment

CweStatus = Literal["supported", "unsupported", "ambiguous", "missing"]


@dataclass(frozen=True)
class Decision:
    """A verdict with categorical strength and reason codes."""

    verdict: Verdict
    strength: Strength
    reasons: tuple[str, ...]


def decide(
    *,
    has_plan: bool,
    readiness: str | None,
    baseline_status: str | None,
    probe_status: str | None,
    comparison: Comparison | None,
    assessment: RuleAssessment | None,
    provenance: ProvenanceClass,
    runtime_record_error: bool = False,
    probe_transport_error: bool = True,
    cwe_status: CweStatus = "supported",
) -> Decision:
    """Apply quality gates before considering a CWE-specific oracle."""
    if runtime_record_error:
        return Decision("error", "none", ("runtime_record_error",))
    if not has_plan:
        return Decision("not_tested", "none", ("missing_plan",))
    if readiness != "ready":
        return Decision("not_tested", "none", (f"plan_{readiness}",))
    if probe_status is None or probe_status in {"skipped", "blocked"}:
        return Decision("not_tested", "none", ("probe_not_executed",))
    if probe_status == "failed":
        if not probe_transport_error:
            return Decision("error", "none", ("runtime_record_error",))
        return Decision("inconclusive", "none", ("probe_transport_failed",))
    if baseline_status != "completed":
        return Decision("inconclusive", "none", ("baseline_not_completed",))
    if comparison is None or not comparison.comparable:
        reasons = comparison.reasons if comparison else ("missing_comparison",)
        return Decision("inconclusive", "none", reasons)
    if cwe_status == "ambiguous":
        return Decision("inconclusive", "none", ("ambiguous_cwe",))
    if cwe_status == "missing":
        return Decision("inconclusive", "none", ("missing_cwe",))
    if assessment is None or cwe_status == "unsupported":
        return Decision("inconclusive", "none", ("unsupported_cwe",))
    if assessment.contradictions:
        return Decision("inconclusive", "weak", assessment.contradictions)
    if assessment.strong_oracle and provenance == "real_lab":
        return Decision("verified", "strong", ("trusted_cwe_oracle",))
    if assessment.strong_oracle:
        return Decision("inconclusive", "strong", ("untrusted_run_provenance",))
    if assessment.weak_signals:
        return Decision("inconclusive", "weak", assessment.weak_signals)
    return Decision("not_reproduced", "none", ("no_violation_observed",))
