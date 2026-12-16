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
from module_ai_agent.schemas.contracts import is_branch_guarded_static_candidate

SQL_COMMENT = re.compile(r"/\*[\s\S]*?\*/")
PARAM_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_-]{0,47}(?:\[[A-Za-z0-9_-]{1,32}\])?$")
_WP_ADMIN_LOGIN_SETUP = "HTTP_SETUP:POST /wp-login.php log=admin&pwd=admin&wp-submit=Log+In&testcookie=1"
_ROUTE_UNSAFE_RE = re.compile(r"(?i)(?:://|//|\.\.|%2e|[?#\\]|[\x00-\x1f\x7f])")
_DYNAMIC_SOURCE_MARKERS = (
    "get_params(",
    "get_query_params(",
    "get_body_params(",
    "get_json_params(",
    "extract(",
)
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


def _is_safe_route(route: str) -> bool:
    """Verify a route is a relative path without schemes, authority, traversal, query, or ctrl."""
    if not route or not route.startswith("/"):
        return False
    return not _ROUTE_UNSAFE_RE.search(route)


def _normalize_route_for_match(route: str) -> str:
    """Normalize a single trailing slash for non-root routes."""
    if route == "/":
        return "/"
    return route[:-1] if route.endswith("/") else route


def _format_value_repr(value: object, *, limit: int = 120) -> str:
    """Safely quote and bound a value for validation error diagnostics."""
    if isinstance(value, str) and len(value) > limit:
        return repr(f"{value[:limit]}...")
    return repr(value)


def _is_dynamic_parameter_bag(known: dict[str, object], context: CandidateContext) -> bool:
    """Report whether Module 1 entry context represents a dynamic parameter bag."""
    if known.get("parameter") is not None:
        return False
    if known.get("parameter_mode") == "dynamic":
        return True
    candidates = known.get("parameter_candidates")
    if isinstance(candidates, list) and bool(candidates):
        return True
    return any(
        marker in str(ev.expression or "")
        for ev in context.evidence
        for marker in _DYNAMIC_SOURCE_MARKERS
    )


def _is_grounded_parameter(parameter: str, context: CandidateContext) -> bool:
    """Verify a proposed dynamic parameter name is strictly formatted and grounded."""
    if not PARAM_NAME_RE.fullmatch(parameter):
        return False
    known = context.candidate.entry_context or {}
    candidates = known.get("parameter_candidates")
    if isinstance(candidates, list) and parameter in candidates:
        return True
    token_re = re.compile(
        rf"(?:\${re.escape(parameter)}\b|['\"]{re.escape(parameter)}['\"])"
    )
    for excerpt in context.excerpts:
        if token_re.search(str(excerpt.get("text") or "")):
            return True
    for ev in context.evidence:
        if token_re.search(str(ev.expression or "")):
            return True
    return False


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

    is_dynamic_bag = _is_dynamic_parameter_bag(known, context)
    resolved_target = draft.target
    for key in ("method", "route", "parameter"):
        value = getattr(draft.target, key)
        known_value = known.get(key)
        if key == "method" and known_value == "ANY":
            if value not in {"GET", "POST"}:
                raise PlanValidationError(
                    "Generated method must be GET or POST when Module 1 entry context is ANY"
                )
        elif key == "route":
            if value is None and known_value is None:
                continue
            if (
                isinstance(value, str)
                and isinstance(known_value, str)
                and _is_safe_route(value)
                and _is_safe_route(known_value)
                and _normalize_route_for_match(value) == _normalize_route_for_match(known_value)
            ):
                if value != known_value:
                    resolved_target = resolved_target.model_copy(update={"route": known_value})
            else:
                raise PlanValidationError(
                    "Generated route is unsupported by Module 1 entry context "
                    f"(generated={_format_value_repr(value)}, "
                    f"expected={_format_value_repr(known_value)})"
                )
        elif key == "parameter" and is_dynamic_bag:
            if value is not None and not _is_grounded_parameter(value, context):
                raise PlanValidationError(
                    "Generated parameter is unsupported by Module 1 entry context"
                )
        elif value != known_value:
            raise PlanValidationError(f"Generated {key} is unsupported by Module 1 entry context")

    has_target_field = any(
        getattr(resolved_target, key) for key in ("method", "route", "parameter")
    )
    has_entry_basis = bool(known.get("basis"))
    extra_diagnostics: list[str] = []
    if has_target_field and not has_entry_basis:
        extra_diagnostics.append("Entry context lacks recorded basis")

    if len(draft.test_cases) > 4:
        raise PlanValidationError("Too many generated test cases")
    if len({case.test_id for case in draft.test_cases}) != len(draft.test_cases):
        raise PlanValidationError("Duplicate test case ID")

    raw_fixed = known.get("fixed_params")
    fixed_params: dict[str, str] = (
        {
            str(k): str(v)
            for k, v in raw_fixed.items()
            if isinstance(k, str) and isinstance(v, str) and PARAM_NAME_RE.fullmatch(k)
        }
        if isinstance(raw_fixed, dict)
        else {}
    )
    allowed_input_keys = ({draft.target.parameter} if draft.target.parameter else set()) | set(
        fixed_params
    )
    normalized_cases = []
    if known.get("route") is None and draft.test_cases and not draft.target.parameter:
        extra_diagnostics.append(
            "Discarded generated test cases: entry_context lacks HTTP route and parameter"
        )
    else:
        for index, case in enumerate(draft.test_cases, 1):
            if case.test_id != f"TEST-{index:03d}":
                raise PlanValidationError("Test case IDs must be deterministic")
            if not set(case.evidence_ids).issubset(allowed_ids):
                raise PlanValidationError("Test case cites unknown evidence ID")
            if (
                not draft.target.parameter
                or draft.target.parameter not in case.input
                or not set(case.input).issubset(allowed_input_keys)
            ):
                if known.get("route") is None:
                    normalized_cases = []
                    extra_diagnostics.append(
                        "Discarded generated test cases: entry_context lacks HTTP route"
                    )
                    break
                raise PlanValidationError("Test input does not match known parameter")
            merged_input = dict(case.input)
            for fk, fv in fixed_params.items():
                if fk in merged_input and merged_input[fk] != fv:
                    raise PlanValidationError(f"Fixed parameter {fk!r} does not match entry context")
                merged_input.setdefault(fk, fv)
            if any(_is_blocked_payload(value) for value in merged_input.values()):
                raise PlanValidationError("Test input violates safety limits")
            if len(case.expected_observation) > 500:
                raise PlanValidationError("Expected observation exceeds limit")
            normalized_cases.append(case.model_copy(update={"input": merged_input}))

    prerequisites = list(draft.prerequisites)
    if (
        known.get("auth_required") is True
        and not any(p.strip().lower().startswith("http_setup:") for p in prerequisites)
    ):
        prerequisites.append(_WP_ADMIN_LOGIN_SETUP)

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

    branch_guarded_only = is_branch_guarded_static_candidate(candidate)
    has_unsupported_static_cwe = bool(static_cwes) and not (static_cwes & SUPPORTED_CWES)
    if candidate.language not in SUPPORTED_LANGUAGES:
        readiness = "unsupported"
        extra_diagnostics.append(f"Unsupported language for planning: {candidate.language}")
    elif reasoning.disposition == "unsupported" or (
        has_unsupported_static_cwe and not ai_supported
    ):
        readiness = "unsupported"
    elif not static_supported and not ai_supported:
        readiness = "needs_context"
        extra_diagnostics.append(
            "Candidate lacks supported static CWE or entry context; requires additional context"
        )
    elif not static_supported and ai_supported:
        readiness = "needs_context"
        extra_diagnostics.append(
            "Exploratory AI hypothesis requires review before sandbox execution"
        )
    elif (
        not all((resolved_target.method, resolved_target.route, resolved_target.parameter))
        or not has_entry_basis
        or (
            not branch_guarded_only
            and (
                candidate.analysis_status != "suspected"
                or not candidate.paths
                or any(not path.complete for path in candidate.paths)
                or candidate.unresolved
            )
        )
        or context.has_essential_source_error
        or reasoning.disposition != "plausible"
        or not reasoning.supporting_evidence_ids
        or not {"source", "sink"}.issubset({item.kind for item in context.evidence})
        or not has_valid_case_sequence
    ):
        readiness = "needs_context"
    else:
        readiness = "ready"
        if branch_guarded_only:
            extra_diagnostics.append(
                "Static path is conditional-branch-guarded; "
                "runtime reachability requires sandbox verification"
            )

    return TestPlan(
        plan_id=f"PLAN-{candidate.id.removeprefix('CAND-')}",
        candidate_id=candidate.id,
        language=candidate.language,
        hypothesized_cwes=reasoning.hypotheses,
        readiness=readiness,
        reasoning=reasoning,
        target=resolved_target,
        prerequisites=prerequisites,
        test_cases=(
            normalized_cases
            if readiness != "unsupported" and (static_supported or ai_supported)
            else []
        ),
        evidence_catalog=list(context.evidence),
        diagnostics=[*context.limitations, *draft.diagnostics, *extra_diagnostics],
        provider=provider,
        model_id=model_id,
        prompt_version=prompt_version,
    )
