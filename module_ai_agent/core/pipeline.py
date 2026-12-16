"""Sequential candidate-level orchestration and atomic JSON export."""

from __future__ import annotations

import os
import sys
import tempfile
from pathlib import Path

from pydantic import ValidationError

from module_ai_agent.agents.generation import PROMPT_VERSION as GENERATION_VERSION
from module_ai_agent.agents.generation import generate
from module_ai_agent.agents.reasoning import PROMPT_VERSION as REASONING_VERSION
from module_ai_agent.agents.reasoning import reason
from module_ai_agent.input.intake import SourceReader, build_context, load_candidates
from module_ai_agent.llm.pacing import RequestBudgetExhaustedError, is_retryable_provider_error
from module_ai_agent.llm.providers import Provider, ProviderError
from module_ai_agent.schemas import (
    SUPPORTED_LANGUAGES,
    Candidate,
    EvidenceRef,
    PlanEnvelope,
    ReasoningResult,
    Target,
    TestPlan,
)
from module_ai_agent.validation.validator import PlanValidationError, validate_plan


def _candidate_priority(candidate: Candidate) -> tuple[int, str]:
    """Prioritize static candidates with entry_context/paths ahead of ML-only candidates."""
    has_static = any(sig.kind == "static" for sig in candidate.signals)
    has_context = bool(candidate.entry_context) or bool(candidate.paths)
    if has_static and has_context:
        tier = 0
    elif has_static:
        tier = 1
    else:
        tier = 2
    return (tier, candidate.id)


def _failed_plan(
    candidate_id: str,
    language: str,
    evidence_catalog: list[EvidenceRef],
    message: str,
    provider: Provider,
) -> TestPlan:
    """Build a conservative unsupported plan when planning fails."""
    return TestPlan(
        plan_id=f"PLAN-{candidate_id.removeprefix('CAND-')}",
        candidate_id=candidate_id,
        language=language,
        hypothesized_cwes=[],
        readiness="unsupported",
        reasoning=ReasoningResult(
            summary="Planning failed; no vulnerability conclusion",
            observed_facts=[],
            supporting_evidence_ids=[],
            hypotheses=[],
            assumptions=[],
            uncertainties=[message],
            missing_context=[],
            disposition="unsupported",
        ),
        target=Target(),
        prerequisites=[],
        test_cases=[],
        evidence_catalog=evidence_catalog,
        diagnostics=[message],
        provider=provider.name,
        model_id=provider.model_id,
        prompt_version=f"{REASONING_VERSION}+{GENERATION_VERSION}",
    )


def _budget_exhausted_plan(
    candidate_id: str,
    language: str,
    evidence_catalog: list[EvidenceRef],
    message: str,
    provider: Provider,
) -> TestPlan:
    """Build a graceful needs_context plan when --max-requests budget is exhausted."""
    return TestPlan(
        plan_id=f"PLAN-{candidate_id.removeprefix('CAND-')}",
        candidate_id=candidate_id,
        language=language,
        hypothesized_cwes=[],
        readiness="needs_context",
        reasoning=ReasoningResult(
            summary=(
                "Planning deferred because request budget was exhausted; "
                "no vulnerability conclusion"
            ),
            observed_facts=[],
            supporting_evidence_ids=[],
            hypotheses=[],
            assumptions=[],
            uncertainties=[message],
            missing_context=["request_budget_exhausted"],
            disposition="uncertain",
        ),
        target=Target(),
        prerequisites=[],
        test_cases=[],
        evidence_catalog=evidence_catalog,
        diagnostics=[message],
        provider=provider.name,
        model_id=provider.model_id,
        prompt_version=f"{REASONING_VERSION}+{GENERATION_VERSION}",
    )


def _is_ungrounded_ml_only(candidate: Candidate) -> bool:
    """Return True when a candidate has only ML signals without static path, CWE, or context."""
    return (
        not any(sig.kind == "static" for sig in candidate.signals)
        and not candidate.cwe_hypotheses
        and not candidate.paths
        and candidate.entry_context is None
    )


def _ungrounded_ml_plan(
    candidate: Candidate,
    evidence_catalog: list[EvidenceRef],
    provider: Provider,
) -> TestPlan:
    """Build a deterministic plan for an ungrounded ML-only candidate without calling a live LLM."""
    supported_lang = candidate.language in SUPPORTED_LANGUAGES
    message = (
        "Skipped live LLM call: ML-only candidate lacks static flow and entry_context"
        if supported_lang
        else f"Unsupported language for planning: {candidate.language}"
    )
    return TestPlan(
        plan_id=f"PLAN-{candidate.id.removeprefix('CAND-')}",
        candidate_id=candidate.id,
        language=candidate.language,
        hypothesized_cwes=[],
        readiness="needs_context" if supported_lang else "unsupported",
        reasoning=ReasoningResult(
            summary=(
                "Skipped live LLM call for ML-only candidate lacking static path and "
                "entry_context; no vulnerability conclusion"
            ),
            observed_facts=[],
            supporting_evidence_ids=[],
            hypotheses=[],
            assumptions=[],
            uncertainties=[message],
            missing_context=(
                ["static_path", "entry_context", "cwe_hypothesis"] if supported_lang else []
            ),
            disposition="uncertain" if supported_lang else "unsupported",
        ),
        target=Target(),
        prerequisites=[],
        test_cases=[],
        evidence_catalog=evidence_catalog,
        diagnostics=[message],
        provider=provider.name,
        model_id=provider.model_id,
        prompt_version=f"{REASONING_VERSION}+{GENERATION_VERSION}",
    )


def run_pipeline(
    candidates_file: Path,
    project: Path,
    provider: Provider,
    *,
    exploratory: bool = False,
    skip_ungrounded_ml: bool | None = None,
) -> PlanEnvelope:
    """Create one versioned plan per candidate without executing target code."""
    source = load_candidates(candidates_file)
    reader = SourceReader(project)
    pacer = getattr(provider, "pacer", None)
    should_skip_ml = (provider.name != "mock") if skip_ungrounded_ml is None else skip_ungrounded_ml
    output_order = [candidate.id for candidate in source.candidates]
    dispatch_order = sorted(source.candidates, key=_candidate_priority)
    plans_by_id: dict[str, TestPlan] = {}
    deferred_queue: list[tuple[Candidate, list[EvidenceRef], str]] = []
    diagnostics: list[str] = []

    def _plan_candidate(candidate: Candidate) -> tuple[TestPlan, list[EvidenceRef]]:
        evidence_catalog: list[EvidenceRef] = []
        context = build_context(candidate, reader)
        evidence_catalog = list(context.evidence)
        if pacer is not None and getattr(pacer, "is_exhausted", False):
            raise RequestBudgetExhaustedError(
                f"request_budget_exhausted: reached max_requests={pacer.max_requests}"
            )
        analysis = reason(context, provider, exploratory=exploratory)
        draft = generate(context, analysis, provider)
        plan = validate_plan(
            context,
            analysis,
            draft,
            provider=provider.name,
            model_id=provider.model_id,
            prompt_version=f"{REASONING_VERSION}+{GENERATION_VERSION}",
        )
        return plan, evidence_catalog

    for candidate in dispatch_order:
        evidence_catalog: list[EvidenceRef] = []
        try:
            context = build_context(candidate, reader)
            evidence_catalog = list(context.evidence)
            if not exploratory and should_skip_ml and _is_ungrounded_ml_only(candidate):
                plans_by_id[candidate.id] = _ungrounded_ml_plan(
                    candidate, evidence_catalog, provider
                )
                continue
            if pacer is not None and getattr(pacer, "is_exhausted", False):
                raise RequestBudgetExhaustedError(
                    f"request_budget_exhausted: reached max_requests={pacer.max_requests}"
                )
            analysis = reason(context, provider, exploratory=exploratory)
            draft = generate(context, analysis, provider)
            plan = validate_plan(
                context,
                analysis,
                draft,
                provider=provider.name,
                model_id=provider.model_id,
                prompt_version=f"{REASONING_VERSION}+{GENERATION_VERSION}",
            )
            plans_by_id[candidate.id] = plan
        except RequestBudgetExhaustedError as error:
            message = f"{candidate.id}: request_budget_exhausted: {error}"
            diagnostics.append(message)
            plans_by_id[candidate.id] = _budget_exhausted_plan(
                candidate.id, candidate.language, evidence_catalog, message, provider
            )
        except ProviderError as error:
            message = f"{candidate.id}: {type(error).__name__}: {error}"
            budget_available = pacer is None or not getattr(pacer, "is_exhausted", False)
            if is_retryable_provider_error(error) and budget_available:
                deferred_queue.append((candidate, evidence_catalog, message))
            else:
                diagnostics.append(message)
                plans_by_id[candidate.id] = _failed_plan(
                    candidate.id, candidate.language, evidence_catalog, message, provider
                )
        except (PlanValidationError, ValidationError, ValueError) as error:
            message = f"{candidate.id}: {type(error).__name__}: {error}"
            diagnostics.append(message)
            plans_by_id[candidate.id] = _failed_plan(
                candidate.id, candidate.language, evidence_catalog, message, provider
            )

    if deferred_queue:
        log_stream = getattr(pacer, "_log_stream", None) or sys.stderr
        if pacer is not None and getattr(pacer, "is_exhausted", False):
            for candidate, evidence_catalog, initial_message in deferred_queue:
                message = (
                    f"{candidate.id}: request_budget_exhausted before deferred retry "
                    f"(initial error: {initial_message})"
                )
                diagnostics.append(message)
                plans_by_id[candidate.id] = _budget_exhausted_plan(
                    candidate.id, candidate.language, evidence_catalog, message, provider
                )
        else:
            print(
                f"[M2][DeferredRetry] Retrying {len(deferred_queue)} "
                "transiently failed candidate(s)...",
                file=log_stream,
            )
            for candidate, evidence_catalog, initial_message in deferred_queue:
                try:
                    plan, _ = _plan_candidate(candidate)
                    plans_by_id[candidate.id] = plan
                except RequestBudgetExhaustedError as error:
                    message = (
                        f"{candidate.id}: request_budget_exhausted during deferred retry "
                        f"after initial error ({initial_message}): {error}"
                    )
                    diagnostics.append(message)
                    plans_by_id[candidate.id] = _budget_exhausted_plan(
                        candidate.id, candidate.language, evidence_catalog, message, provider
                    )
                except (ProviderError, PlanValidationError, ValidationError, ValueError) as error:
                    message = (
                        f"{candidate.id}: deferred retry failed after initial error "
                        f"({initial_message}); retry error: {type(error).__name__}: {error}"
                    )
                    diagnostics.append(message)
                    plans_by_id[candidate.id] = _failed_plan(
                        candidate.id, candidate.language, evidence_catalog, message, provider
                    )

    plans = [plans_by_id[candidate_id] for candidate_id in output_order]
    report = PlanEnvelope(
        schema_version="1.0",
        source_scan={
            "schema_version": source.schema_version,
            "scan_id": str(source.scan["scan_id"]),
        },
        plans=plans,
        diagnostics=diagnostics,
    )
    return PlanEnvelope.model_validate_json(report.model_dump_json())


def write_plans(report: PlanEnvelope, output: Path) -> None:
    """Atomically write schema-valid UTF-8 JSON with Windows-safe cleanup."""
    output.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary = tempfile.mkstemp(prefix=".test-plans-", dir=output.parent)
    fd_closed = False
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
            fd_closed = True
            stream.write(report.model_dump_json(indent=2))
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, output)
    finally:
        if not fd_closed:
            try:
                os.close(descriptor)
            except OSError:
                pass
        if os.path.exists(temporary):
            try:
                os.unlink(temporary)
            except OSError:
                pass
