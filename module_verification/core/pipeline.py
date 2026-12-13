"""Offline orchestration from authentic upstream input to Module 4 report."""

from __future__ import annotations

import hashlib
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path

from module_ai_agent.schemas.contracts import Candidate, TestPlan
from module_sandbox.schemas.contracts import ExecutionEnvelope
from module_verification.core.decision_engine import CweStatus, decide
from module_verification.evidence.comparator import compare
from module_verification.evidence.normalizer import normalize, sanitize_text
from module_verification.evidence.provenance import classify_provenance
from module_verification.input.correlator import CorrelatedFinding, correlate
from module_verification.input.loader import LoadedInputs, load_inputs
from module_verification.reporting.metrics import verdict_counts
from module_verification.schemas.contracts import (
    ObservationSummary,
    SourceProvenance,
    VerificationReport,
    VerifiedFinding,
)
from module_verification.validation.integrity import validate_integrity
from module_verification.verification.base import RuleContext
from module_verification.verification.registry import RULES


def _resolve_cwe(candidate: Candidate, plan: TestPlan | None) -> tuple[str | None, CweStatus]:
    candidate_cwes = {item.cwe for item in candidate.cwe_hypotheses if item.cwe}
    selected = candidate_cwes
    if plan is not None:
        selected = {
            item.cwe
            for item in plan.hypothesized_cwes
            if item.origin == "static" and item.cwe in candidate_cwes
        }
    if not selected:
        return None, "missing"
    if len(selected) > 1:
        return None, "ambiguous"
    cwe_id = next(iter(selected))
    return cwe_id, ("supported" if cwe_id in RULES else "unsupported")


def _finding(join: CorrelatedFinding, trace: ExecutionEnvelope) -> VerifiedFinding:
    plan = join.plan
    candidate = join.candidate
    cwe_id, cwe_status = _resolve_cwe(candidate, plan)
    catalog = {item.evidence_id: item for item in join.evidence}
    observations = [normalize(record, catalog) for record in join.records]
    baseline = next((item for item in observations if item.role == "baseline"), None)
    probe = next((item for item in observations if item.role == "probe"), None)
    probe_record = next((item for item in join.records if item.role == "probe"), None)
    comparison = compare(baseline, probe) if baseline or probe else None
    assessment = None
    if (
        cwe_id is not None
        and cwe_id in RULES
        and plan is not None
        and baseline is not None
        and probe is not None
        and comparison is not None
        and comparison.comparable
    ):
        context = RuleContext(trace.run_id, candidate.id, plan.plan_id, baseline, probe, comparison)
        assessment = RULES[cwe_id](context)
    envelope_failed = trace.status != "completed" or bool(trace.errors)
    record_defect = any(
        item.reason_code == "evidence_incomplete"
        or (item.test_id is None and item.status == "failed")
        or (item.role == "baseline" and item.status == "failed" and item.transport_error is None)
        for item in join.records
    )
    unrecorded_failure = (
        plan is not None
        and plan.readiness == "ready"
        and probe_record is None
        and not any(item.test_id is None for item in join.records)
        and envelope_failed
    )
    decision = decide(
        has_plan=plan is not None,
        readiness=plan.readiness if plan else None,
        baseline_status=baseline.status if baseline else None,
        probe_status=probe.status if probe else None,
        comparison=comparison,
        assessment=assessment,
        provenance=classify_provenance(trace),
        runtime_record_error=record_defect or unrecorded_failure,
        probe_transport_error=bool(probe_record and probe_record.transport_error is not None),
        cwe_status=cwe_status,
    )
    summary = None
    if baseline or probe:
        summary = ObservationSummary(
            baseline_status=baseline.status_code if baseline else None,
            probe_status=probe.status_code if probe else None,
            status_changed=comparison.status_changed if comparison else None,
            body_hash_changed=comparison.body_hash_changed if comparison else None,
            elapsed_ms_delta=comparison.elapsed_ms_delta if comparison else None,
            truncated=bool((baseline and baseline.truncated) or (probe and probe.truncated)),
        )
    supporting = sorted({identifier for item in observations for identifier in item.evidence_ids})
    source = candidate.anchor
    rationale = {
        "verified": "A trusted, linked CWE-specific oracle established the violation.",
        "not_reproduced": "The comparable completed test showed no violation signal.",
        "inconclusive": "The available observations do not establish the CWE-specific violation.",
        "not_tested": "No admissible completed probe was available.",
        "error": "A runtime evidence defect prevented a meaningful determination.",
    }
    if decision.verdict == "verified":
        missing: list[str] = []
    elif assessment is not None:
        missing = list(assessment.missing_requirements)
    elif (
        decision.verdict == "inconclusive" and comparison is not None and not comparison.comparable
    ):
        missing = list(comparison.reasons)
    else:
        missing = []
    return VerifiedFinding(
        candidate_id=candidate.id,
        plan_id=plan.plan_id if plan else None,
        cwe_id=cwe_id,
        verdict=decision.verdict,
        evidence_strength=decision.strength,
        reason_codes=list(decision.reasons),
        rationale=[rationale[decision.verdict]],
        supporting_evidence_ids=supporting,
        contradicting_evidence_ids=[],
        missing_requirements=missing,
        test_ids=sorted(item.test_id for item in plan.test_cases) if plan else [],
        source_location=sanitize_text(f"{source.file_path}:{source.start_line}", 256),
        observation_summary=summary,
    )


def _source(inputs: LoadedInputs) -> SourceProvenance:
    trace = inputs.traces
    return SourceProvenance(
        input_file_sha256=inputs.hashes,
        source_schema_versions={"candidates": "2.0", "plans": "1.0", "traces": "1.0"},
        source_scan_id=inputs.candidates.scan["scan_id"],
        source_execution_run_id=trace.run_id,
        lab_id=trace.lab_id,
        image_id=trace.sandbox.image_digest,
        execution_mode=trace.execution_mode,
        provenance_class=classify_provenance(trace),
    )


def verify(
    candidate_path: Path,
    plan_path: Path,
    trace_path: Path,
    *,
    clock: Callable[[], datetime] | None = None,
) -> VerificationReport:
    """Validate and correlate existing evidence, then issue bounded verdicts.

    Args:
        candidate_path: Module 1 Candidate V2 file.
        plan_path: Module 2 PlanEnvelope v1.0 file.
        trace_path: Module 3 ExecutionEnvelope v1.0 file.
        clock: Optional UTC clock for deterministic tests.

    Returns:
        A schema-valid Module 4 report. No output files are written.

    """
    inputs = load_inputs(candidate_path, plan_path, trace_path)
    validate_integrity(inputs)
    findings = [_finding(item, inputs.traces) for item in correlate(inputs)]
    digest = hashlib.sha256(
        "".join(inputs.hashes[name] for name in sorted(inputs.hashes)).encode()
    ).hexdigest()
    limitations = [
        "Module 3 has no trusted CWE-specific browser, database, process or file oracle.",
        "HTTP and application log observations alone cannot establish verification.",
    ]
    if inputs.traces.execution_mode == "dry_run":
        limitations.append("Dry run made no HTTP requests; skipped probes are not tested.")
    if classify_provenance(inputs.traces) == "unknown":
        limitations.append("Module 3 runtime metadata has no independent lab attestation.")
    return VerificationReport(
        verification_run_id="VER-" + digest[:16].upper(),
        created_at=clock() if clock else datetime.now(UTC),
        source=_source(inputs),
        findings=findings,
        summary=verdict_counts(findings),
        limitations=limitations,
    )
