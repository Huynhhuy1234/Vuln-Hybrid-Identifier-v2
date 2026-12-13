"""Pure rule input, assessment and proof gating."""

from __future__ import annotations

from dataclasses import dataclass

from module_verification.evidence.comparator import Comparison
from module_verification.evidence.normalizer import Observation
from module_verification.monitoring.provider import OracleKind, TrustedOracle


@dataclass(frozen=True)
class RuleContext:
    """Completed baseline/probe pair and an optional trusted oracle."""

    run_id: str
    candidate_id: str
    plan_id: str
    baseline: Observation
    probe: Observation
    comparison: Comparison
    oracle: TrustedOracle | None = None


@dataclass(frozen=True)
class RuleAssessment:
    """Rule signals, missing proof and explicit contradictions."""

    weak_signals: tuple[str, ...]
    strong_oracle: bool
    missing_requirements: tuple[str, ...]
    contradictions: tuple[str, ...]


def oracle_is_valid(context: RuleContext, expected_kind: OracleKind) -> bool:
    """Require typed, attested, exact-run proof outside the HTTP/log channel."""
    oracle = context.oracle
    return bool(
        oracle
        and oracle.kind == expected_kind
        and oracle.run_id == context.run_id
        and oracle.plan_id == context.plan_id
        and oracle.candidate_id == context.candidate_id
        and oracle.test_id == context.probe.test_id
        and oracle.producer
        and oracle.attested
        and oracle.owned_lab
        and oracle.baseline_absent
        and oracle.outcome_observed
    )


def build_assessment(
    context: RuleContext, kind: OracleKind, weak_signals: tuple[str, ...]
) -> RuleAssessment:
    """Keep weak HTTP/log signals distinct from instrumented proof."""
    strong = oracle_is_valid(context, kind)
    contradictions = ()
    if context.oracle is not None and not strong:
        contradictions = ("oracle_invalid_or_unlinked",)
    return RuleAssessment(
        weak_signals=tuple(sorted(set(weak_signals))),
        strong_oracle=strong,
        missing_requirements=() if strong else (f"trusted_{kind}_oracle",),
        contradictions=contradictions,
    )
