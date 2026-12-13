"""Exact candidate, plan, test and evidence joins."""

from __future__ import annotations

from dataclasses import dataclass

from module_ai_agent.schemas.contracts import Candidate, TestPlan
from module_sandbox.schemas.contracts import EvidenceItem, ExecutionRecord
from module_verification.input.loader import LoadedInputs


@dataclass(frozen=True)
class CorrelatedFinding:
    """One candidate with its exact plan and scoped execution records."""

    candidate: Candidate
    plan: TestPlan | None
    records: tuple[ExecutionRecord, ...]
    evidence: tuple[EvidenceItem, ...]


def correlate(inputs: LoadedInputs) -> tuple[CorrelatedFinding, ...]:
    """Join only by stable upstream identifiers after integrity validation."""
    plans = {item.candidate_id: item for item in inputs.plans.plans}
    evidence = {item.evidence_id: item for item in inputs.traces.evidence}
    result = []
    for candidate in sorted(inputs.candidates.candidates, key=lambda item: item.id):
        plan = plans.get(candidate.id)
        records = tuple(
            item
            for item in inputs.traces.records
            if plan is not None and item.plan_id == plan.plan_id
        )
        items = tuple(
            evidence[identifier] for record in records for identifier in record.evidence_ids
        )
        result.append(CorrelatedFinding(candidate, plan, records, items))
    return tuple(result)
