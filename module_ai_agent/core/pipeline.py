"""Sequential candidate-level orchestration and atomic JSON export."""

from __future__ import annotations

import os
import tempfile
from pathlib import Path

from pydantic import ValidationError

from module_ai_agent.agents.generation import PROMPT_VERSION as GENERATION_VERSION
from module_ai_agent.agents.generation import generate
from module_ai_agent.agents.reasoning import PROMPT_VERSION as REASONING_VERSION
from module_ai_agent.agents.reasoning import reason
from module_ai_agent.input.intake import SourceReader, build_context, load_candidates
from module_ai_agent.llm.pacing import RequestBudgetExhaustedError
from module_ai_agent.llm.providers import Provider, ProviderError
from module_ai_agent.schemas import EvidenceRef, PlanEnvelope, ReasoningResult, Target, TestPlan
from module_ai_agent.validation.validator import PlanValidationError, validate_plan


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


def run_pipeline(
    candidates_file: Path, project: Path, provider: Provider, *, exploratory: bool = False
) -> PlanEnvelope:
    """Create one versioned plan per candidate without executing target code."""
    source = load_candidates(candidates_file)
    reader = SourceReader(project)
    pacer = getattr(provider, "pacer", None)
    plans: list[TestPlan] = []
    diagnostics: list[str] = []
    for candidate in sorted(source.candidates, key=lambda item: item.id):
        evidence_catalog: list[EvidenceRef] = []
        try:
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
        except RequestBudgetExhaustedError as error:
            message = f"{candidate.id}: request_budget_exhausted: {error}"
            diagnostics.append(message)
            plan = _budget_exhausted_plan(
                candidate.id, candidate.language, evidence_catalog, message, provider
            )
        except (ProviderError, PlanValidationError, ValidationError, ValueError) as error:
            message = f"{candidate.id}: {type(error).__name__}: {error}"
            diagnostics.append(message)
            plan = TestPlan(
                plan_id=f"PLAN-{candidate.id.removeprefix('CAND-')}",
                candidate_id=candidate.id,
                language=candidate.language,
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
        plans.append(plan)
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
