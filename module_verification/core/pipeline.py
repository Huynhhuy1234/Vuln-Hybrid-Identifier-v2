"""Offline orchestration from authentic upstream input to Module 4 report."""

from __future__ import annotations

import hashlib
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path

from module_ai_agent.schemas.contracts import Candidate, TestPlan
from module_sandbox.schemas.contracts import ExecutionEnvelope
from module_verification.core.decision_engine import CweStatus, Decision, decide
from module_verification.evidence.comparator import compare
from module_verification.evidence.normalizer import normalize, sanitize_text
from module_verification.evidence.provenance import classify_provenance
from module_verification.input.correlator import CorrelatedFinding, correlate
from module_verification.input.loader import LoadedInputs, load_inputs
from module_verification.monitoring.provider import extract_lab_oracle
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
        if candidate_cwes:
            selected = {
                item.cwe
                for item in plan.hypothesized_cwes
                if item.origin == "static" and item.cwe in candidate_cwes
            }
        else:
            # Allow ML-only or exploratory candidates where Module 2 proposed a concrete CWE.
            selected = {item.cwe for item in plan.hypothesized_cwes if item.cwe}
    if not selected:
        return None, "missing"
    if len(selected) > 1:
        return None, "ambiguous"
    cwe_id = next(iter(selected))
    return cwe_id, ("supported" if cwe_id in RULES else "unsupported")


_VERDICT_PRIORITY = {
    "error": 5,
    "verified": 4,
    "inconclusive": 3,
    "not_reproduced": 2,
    "not_tested": 1,
}
_STRENGTH_PRIORITY = {"strong": 3, "weak": 2, "none": 1}


def _dedupe(items: list[str]) -> list[str]:
    return list(dict.fromkeys(items))


def _finding(join: CorrelatedFinding, trace: ExecutionEnvelope) -> VerifiedFinding:
    plan = join.plan
    candidate = join.candidate
    cwe_id, cwe_status = _resolve_cwe(candidate, plan)
    catalog = {item.evidence_id: item for item in join.evidence}
    observations = [normalize(record, catalog) for record in join.records]
    baseline = next((item for item in observations if item.role == "baseline"), None)
    probe_pairs = [
        (rec, obs)
        for rec, obs in zip(join.records, observations, strict=True)
        if obs.role == "probe"
    ]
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
        and not probe_pairs
        and not any(item.test_id is None for item in join.records)
        and envelope_failed
    )
    provenance = classify_provenance(trace)

    if not probe_pairs:
        comparison = compare(baseline, None) if baseline else None
        decision = decide(
            has_plan=plan is not None,
            readiness=plan.readiness if plan else None,
            baseline_status=baseline.status if baseline else None,
            probe_status=None,
            comparison=comparison,
            assessment=None,
            provenance=provenance,
            runtime_record_error=record_defect or unrecorded_failure,
            probe_transport_error=False,
            cwe_status=cwe_status,
        )
        selected_probe = None
        selected_comparison = comparison
        missing = (
            list(comparison.reasons)
            if decision.verdict == "inconclusive"
            and comparison is not None
            and not comparison.comparable
            else []
        )
    else:
        evaluations = []
        for probe_record, probe_obs in probe_pairs:
            comp = compare(baseline, probe_obs)
            assess = None
            effective_provenance = provenance
            effective_comp = comp
            oracle = None
            if (
                cwe_id is not None
                and cwe_id in RULES
                and plan is not None
                and baseline is not None
                and (comp.comparable or comp.reasons == ("truncated_capture",))
            ):
                oracle = extract_lab_oracle(cwe_id, trace, baseline, probe_obs)
                if oracle is not None:
                    effective_provenance = "real_lab"
                    if not comp.comparable and comp.reasons == ("truncated_capture",):
                        effective_comp = compare(
                            baseline,
                            probe_obs,
                        )
                        from module_verification.evidence.comparator import Comparison

                        effective_comp = Comparison(
                            True,
                            baseline.status_code != probe_obs.status_code,
                            baseline.body_sha256 != probe_obs.body_sha256,
                            probe_obs.elapsed_ms - baseline.elapsed_ms
                            if probe_obs.elapsed_ms is not None
                            and baseline.elapsed_ms is not None
                            else None,
                            (),
                        )
            if (
                cwe_id is not None
                and cwe_id in RULES
                and plan is not None
                and baseline is not None
                and effective_comp.comparable
            ):
                context = RuleContext(
                    trace.run_id,
                    candidate.id,
                    plan.plan_id,
                    baseline,
                    probe_obs,
                    effective_comp,
                    oracle=oracle,
                )
                assess = RULES[cwe_id](context)
            dec = decide(
                has_plan=plan is not None,
                readiness=plan.readiness if plan else None,
                baseline_status=baseline.status if baseline else None,
                probe_status=probe_obs.status,
                comparison=effective_comp,
                assessment=assess,
                provenance=effective_provenance,
                runtime_record_error=record_defect or unrecorded_failure,
                probe_transport_error=probe_record.transport_error is not None,
                cwe_status=cwe_status,
            )
            evaluations.append((probe_obs, effective_comp, assess, dec))

        top_verdict_rank = max(_VERDICT_PRIORITY[item[3].verdict] for item in evaluations)
        winners = [
            item for item in evaluations if _VERDICT_PRIORITY[item[3].verdict] == top_verdict_rank
        ]
        top_strength_rank = max(_STRENGTH_PRIORITY[item[3].strength] for item in winners)
        strongest_winners = [
            item for item in winners if _STRENGTH_PRIORITY[item[3].strength] == top_strength_rank
        ]
        selected_probe, selected_comparison, _, primary_decision = strongest_winners[0]
        merged_reasons = tuple(_dedupe([reason for _, _, _, d in winners for reason in d.reasons]))
        decision = Decision(primary_decision.verdict, primary_decision.strength, merged_reasons)

        if decision.verdict == "verified":
            missing = []
        else:
            raw_missing: list[str] = []
            for _, comp, assess, dec in winners:
                if assess is not None:
                    raw_missing.extend(assess.missing_requirements)
                elif dec.verdict == "inconclusive" and comp is not None and not comp.comparable:
                    raw_missing.extend(comp.reasons)
            missing = _dedupe(raw_missing)

    summary = None
    if baseline or selected_probe:
        any_truncated = bool(
            (baseline and baseline.truncated) or any(obs.truncated for _, obs in probe_pairs)
        )
        status_changed = selected_comparison.status_changed if selected_comparison else None
        body_hash_changed = (
            selected_comparison.body_hash_changed if selected_comparison else None
        )
        elapsed_ms_delta = selected_comparison.elapsed_ms_delta if selected_comparison else None
        if baseline and selected_probe:
            if (
                status_changed is None
                and baseline.status_code is not None
                and selected_probe.status_code is not None
            ):
                status_changed = baseline.status_code != selected_probe.status_code
            if (
                body_hash_changed is None
                and baseline.body_sha256 is not None
                and selected_probe.body_sha256 is not None
            ):
                body_hash_changed = baseline.body_sha256 != selected_probe.body_sha256
            if (
                elapsed_ms_delta is None
                and baseline.elapsed_ms is not None
                and selected_probe.elapsed_ms is not None
            ):
                elapsed_ms_delta = selected_probe.elapsed_ms - baseline.elapsed_ms
        summary = ObservationSummary(
            baseline_status=baseline.status_code if baseline else None,
            probe_status=selected_probe.status_code if selected_probe else None,
            status_changed=status_changed,
            body_hash_changed=body_hash_changed,
            elapsed_ms_delta=elapsed_ms_delta,
            truncated=any_truncated,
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
    has_verified = any(item.verdict == "verified" for item in findings)
    if has_verified:
        limitations = [
            "Only instrumented lab oracles (e.g., DB error telemetry) can establish verification; "
            "uninstrumented CWE classes remain inconclusive without a dedicated oracle.",
        ]
    else:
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
