"""Cross-reference checks and non-destructive plan policy."""

from __future__ import annotations

import re

from module_ai_agent.input.intake import CandidateContext
from module_ai_agent.schemas import (
    SUPPORTED_CWES,
    SUPPORTED_LANGUAGES,
    GenerationDraft,
    ReasoningResult,
    TestPlan,
)

SQL_COMMENT = re.compile(r"/\*[\s\S]*?\*/")
BLOCKED = re.compile(
    r"(?i)("
    r"\brm\s+-[a-z0-9-]*[rf]"
    r"|\bdel\s+/[a-z]*[sqf]"
    r"|\bcmd(?:\.exe)?\s+/c\b"
    r"|\bdelete\s+from\b"
    r"|\bdrop\s+(?:table|database|schema|index|view)\b"
    r"|\btruncate\s+table\b"
    r"|\balter\s+table\b"
    r"|\binto\s+(?:outfile|dumpfile)\b"
    r"|\bxp_cmdshell\b"
    r"|/dev/tcp/"
    r"|[a-z][a-z0-9+.-]*://"
    r"|\b(?:curl|wget|powershell|pwsh|iwr|invoke-webrequest|invoke-restmethod|"
    r"certutil|bitsadmin|nc|ncat|nslookup|dig)\b"
    r")"
)


class PlanValidationError(ValueError):
    """A generated reasoning result or test draft violated plan safety policy."""


def _is_blocked_payload(value: str) -> bool:
    """Check safety limits after stripping SQL inline comments."""
    if len(value) > 128:
        return True
    normalized = SQL_COMMENT.sub(" ", value)
    return bool(BLOCKED.search(normalized))


def validate_plan(
    context: CandidateContext,
    reasoning: ReasoningResult,
    draft: GenerationDraft,
    *,
    provider: str,
    model_id: str,
    prompt_version: str,
) -> TestPlan:
    """Validate target, IDs, evidence, and payloads before export.

    Raises:
        PlanValidationError: If the draft fabricated a target, citation, or unsafe case.

    """
    candidate = context.candidate
    known = candidate.entry_context or {}
    allowed_ids = {item.evidence_id for item in context.evidence}
    if not set(reasoning.supporting_evidence_ids).issubset(allowed_ids):
        raise PlanValidationError("Reasoning cites unknown evidence ID")

    static_cwes = {item.cwe for item in candidate.cwe_hypotheses}
    if any(
        claim.origin == "static" and claim.cwe not in static_cwes for claim in reasoning.hypotheses
    ):
        raise PlanValidationError("Reasoning claims unsupported static CWE")

    for key in ("method", "route", "parameter"):
        value = getattr(draft.target, key)
        known_value = known.get(key)
        if key == "method" and known_value == "ANY":
            if value not in {"GET", "POST"}:
                raise PlanValidationError(
                    "Generated method must be GET or POST when Module 1 entry context is ANY"
                )
        elif value != known_value:
            raise PlanValidationError(f"Generated {key} is unsupported by Module 1 entry context")

    has_target_field = any(getattr(draft.target, key) for key in ("method", "route", "parameter"))
    has_entry_basis = bool(known.get("basis"))
    extra_diagnostics: list[str] = []
    if has_target_field and not has_entry_basis:
        extra_diagnostics.append("Entry context lacks recorded basis")

    if len(draft.test_cases) > 4:
        raise PlanValidationError("Too many generated test cases")
    if len({case.test_id for case in draft.test_cases}) != len(draft.test_cases):
        raise PlanValidationError("Duplicate test case ID")

    for index, case in enumerate(draft.test_cases, 1):
        if case.test_id != f"TEST-{index:03d}":
            raise PlanValidationError("Test case IDs must be deterministic")
        if not set(case.evidence_ids).issubset(allowed_ids):
            raise PlanValidationError("Test case cites unknown evidence ID")
        if not draft.target.parameter or set(case.input) != {draft.target.parameter}:
            raise PlanValidationError("Test input does not match known parameter")
        if any(_is_blocked_payload(value) for value in case.input.values()):
            raise PlanValidationError("Test input violates safety limits")
        if len(case.expected_observation) > 500:
            raise PlanValidationError("Expected observation exceeds limit")

    if draft.test_cases and draft.test_cases[0].kind != "baseline":
        raise PlanValidationError("Baseline test must precede probes")

    static_supported = [
        claim
        for claim in reasoning.hypotheses
        if claim.cwe in SUPPORTED_CWES and claim.origin == "static"
    ]
    ai_supported = [
        claim
        for claim in reasoning.hypotheses
        if claim.cwe in SUPPORTED_CWES and claim.origin == "ai"
    ]
    if ai_supported and not reasoning.supporting_evidence_ids:
        raise PlanValidationError("Exploratory hypothesis lacks supporting evidence")

    has_valid_case_sequence = (
        len(draft.test_cases) >= 2
        and draft.test_cases[0].kind == "baseline"
        and all(case.kind == "security_probe" for case in draft.test_cases[1:])
        and all(bool(case.evidence_ids) for case in draft.test_cases)
    )

    if candidate.language not in SUPPORTED_LANGUAGES:
        readiness = "unsupported"
        extra_diagnostics.append(f"Unsupported language for planning: {candidate.language}")
    elif (not static_supported and not ai_supported) or reasoning.disposition == "unsupported":
        readiness = "unsupported"
    elif not static_supported and ai_supported:
        readiness = "needs_context"
        extra_diagnostics.append(
            "Exploratory AI hypothesis requires review before sandbox execution"
        )
    elif (
        not all((draft.target.method, draft.target.route, draft.target.parameter))
        or not has_entry_basis
        or candidate.analysis_status != "suspected"
        or not candidate.paths
        or any(not path.complete for path in candidate.paths)
        or candidate.unresolved
        or context.has_essential_source_error
        or reasoning.disposition != "plausible"
        or not reasoning.supporting_evidence_ids
        or not {"source", "sink"}.issubset({item.kind for item in context.evidence})
        or not has_valid_case_sequence
    ):
        readiness = "needs_context"
    else:
        readiness = "ready"

    return TestPlan(
        plan_id=f"PLAN-{candidate.id.removeprefix('CAND-')}",
        candidate_id=candidate.id,
        language=candidate.language,
        hypothesized_cwes=reasoning.hypotheses,
        readiness=readiness,
        reasoning=reasoning,
        target=draft.target,
        prerequisites=draft.prerequisites,
        test_cases=draft.test_cases if readiness != "unsupported" else [],
        evidence_catalog=list(context.evidence),
        diagnostics=[*context.limitations, *draft.diagnostics, *extra_diagnostics],
        provider=provider,
        model_id=model_id,
        prompt_version=prompt_version,
    )
